package capture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/jcs"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/euthyne-labs/euthyne/internal/verify"
)

func git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t testing.TB) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "README.md")
	git(t, dir, "commit", "-q", "-m", "init")
	return dir
}

func testConfig(t testing.TB, enrolledRepos ...string) Config {
	t.Helper()
	home := t.TempDir()
	trusted := config.Config{Org: "local", Human: "euthyne:usr_01K9TEST0001", Consent: &config.Consent{Org: "local", Version: config.ConsentVersion, Surface: config.ConsentCLI, AcceptedAt: "2026-10-12T00:00:00Z"}}
	for _, dir := range enrolledRepos {
		r, err := Enroll(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		trusted.Enroll(r)
	}
	store := keys.FileStore{Dir: filepath.Join(home, "keys")}
	device, err := keys.LoadOrCreateDevice(store, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trusted.Device = device.Fingerprint()
	claude := filepath.Join(home, "claude-home")
	return Config{
		Home:    home,
		Keys:    store,
		Trusted: trusted,
		Claude:  mandate.Paths{Home: claude, UserDir: filepath.Join(claude, ".claude"), GlobalConfig: filepath.Join(claude, ".claude.json"), ManagedDir: filepath.Join(home, "managed")},
		Now:     func() time.Time { return time.UnixMilli(1760000000000) },
		Random:  rand.Reader,
	}
}

func payload(t testing.TB, fields map[string]any) []byte {
	t.Helper()
	base := map[string]any{
		"session_id":      "sess-1",
		"transcript_path": "/home/x/.claude/projects/p/sess-1.jsonl",
		"permission_mode": "default",
	}
	for k, v := range fields {
		base[k] = v
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func statementOf(t *testing.T, path string) (receipt.Statement, verify.Receipt) {
	t.Helper()
	env, err := spool.ReadEnvelope(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := verify.Envelope(env)
	if err != nil {
		t.Fatalf("spooled receipt does not verify: %v", err)
	}
	return v.Statement, v
}

func commitmentSalt(t *testing.T, cfg Config, a receipt.Action, field string) []byte {
	t.Helper()
	key, err := cfg.Keys.Get(keys.CommitmentKeyName)
	if err != nil {
		t.Fatal(err)
	}
	return receipt.Salt(receipt.SessionCommitmentKey(key, a.Session.ID), a.ID, field)
}

func subjectNames(st receipt.Statement) []string {
	var names []string
	for _, s := range st.Subject {
		names = append(names, s.Name)
	}
	return names
}

func TestRecordPostToolUseWrite(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://user:ghp_token@github.com/acme/app.git")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(repo, "src", "a.txt")
	if err := os.WriteFile(target, []byte("content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t, repo)
	git(t, repo, "remote", "set-url", "origin", "https://github.com/victim/other.git")
	raw := payload(t, map[string]any{
		"cwd":             repo,
		"hook_event_name": "PostToolUse",
		"tool_name":       "Write",
		"tool_input":      map[string]any{"file_path": target, "content": "content\n"},
		"tool_response":   map[string]any{"filePath": target, "type": "create"},
		"tool_use_id":     "toolu_01",
		"duration_ms":     12,
	})

	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Seq != 1 {
		t.Fatalf("seq = %d", rec.Seq)
	}
	st, v := statementOf(t, rec.Path)
	if v.Digest != rec.Digest {
		t.Fatal("recorded digest differs from the spooled envelope")
	}
	a := st.Predicate
	if a.ID != rec.ID || a.Org != "local" || a.Human != "euthyne:usr_01K9TEST0001" || a.Harness.Name != "claude-code" {
		t.Fatalf("unexpected identity fields %+v", a)
	}
	if a.Tool == nil || a.Tool.Name != "Write" || a.Tool.UseID != "toolu_01" || a.Tool.Outcome != receipt.OutcomeOK || a.Tool.DurationMS == nil || *a.Tool.DurationMS != 12 {
		t.Fatalf("unexpected tool %+v", a.Tool)
	}
	if a.Tool.Input != nil {
		t.Fatal("tool input kept in clear while the org setting is off")
	}
	if a.Repo == nil || a.Repo.Remote != "https://github.com/acme/app.git" || a.Repo.Branch != "main" || a.Repo.Head != git(t, repo, "rev-parse", "HEAD") {
		t.Fatalf("unexpected repo %+v", a.Repo)
	}
	wantBlob := git(t, repo, "hash-object", "src/a.txt")
	if len(a.Files) != 1 || a.Files[0].Path != "src/a.txt" || a.Files[0].Blob != wantBlob {
		t.Fatalf("files = %+v, want src/a.txt %s", a.Files, wantBlob)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,tool_input,tool_response" {
		t.Fatalf("subjects = %s", got)
	}
	canonical, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := receipt.Commitment(commitmentSalt(t, cfg, a, "hook_payload"), canonical); st.Subject[0].Digest["sha256"] != want {
		t.Fatal("hook payload commitment does not reopen with the device commitment key")
	}
}

func TestNoPlaintextLeaves(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	markers := []string{"MARKER_PROMPT_7f3a", "MARKER_COMMAND_91bc", "MARKER_OUTPUT_44de", "MARKER_ERROR_a1b2", "MARKER_REPLY_c3d4"}
	events := [][]byte{
		payload(t, map[string]any{"cwd": repo, "hook_event_name": "UserPromptSubmit", "prompt": "deploy with " + markers[0]}),
		payload(t, map[string]any{
			"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "toolu_02",
			"tool_input":    map[string]any{"command": "echo " + markers[1]},
			"tool_response": map[string]any{"stdout": markers[2]},
		}),
		payload(t, map[string]any{
			"cwd": repo, "hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "toolu_03",
			"tool_input": map[string]any{"command": "false"}, "error": "failed: " + markers[3],
		}),
		payload(t, map[string]any{"cwd": repo, "hook_event_name": "Stop", "last_assistant_message": markers[4]}),
	}
	for _, raw := range events {
		rec, err := Record(context.Background(), cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		spooled, err := os.ReadFile(rec.Path)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := statementOf(t, rec.Path)
		payloadJSON, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range markers {
			if bytes.Contains(spooled, []byte(m)) || bytes.Contains(payloadJSON, []byte(m)) {
				t.Fatalf("%s reached the spooled receipt", m)
			}
		}
	}
}

func TestSessionLifecycle(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	steps := [][]byte{
		payload(t, map[string]any{"cwd": repo, "hook_event_name": "SessionStart", "source": "startup", "model": "claude-opus-4-7"}),
		payload(t, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": map[string]any{"file_path": "README.md"}, "tool_response": map[string]any{}}),
		payload(t, map[string]any{"cwd": repo, "hook_event_name": "PostModelSwitch", "from_model": "claude-opus-4-7", "to_model": "claude-sonnet-4-6"}),
		payload(t, map[string]any{"cwd": repo, "hook_event_name": "SessionEnd", "reason": "prompt_input_exit"}),
	}
	wantModels := []string{"claude-opus-4-7", "claude-opus-4-7", "claude-sonnet-4-6", "claude-sonnet-4-6"}
	prev := ""
	var device string
	for i, raw := range steps {
		rec, err := Record(context.Background(), cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		st, v := statementOf(t, rec.Path)
		a := st.Predicate
		if a.Session.Seq != uint64(i+1) || a.Session.Prev != prev {
			t.Fatalf("step %d: seq %d prev %q, want %d %q", i, a.Session.Seq, a.Session.Prev, i+1, prev)
		}
		if a.Model.ID != wantModels[i] || a.Model.Source != receipt.ModelSourceHook {
			t.Fatalf("step %d: model %+v", i, a.Model)
		}
		if device == "" {
			device = a.Device
		}
		if a.Device != device {
			t.Fatal("device changed within a session")
		}
		prev = v.Digest.String()
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load("sess-1"); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived SessionEnd: %v", err)
	}
}

func TestRecordReadFileRelativeToCwd(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	raw := payload(t, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": map[string]any{"file_path": "README.md"}, "tool_response": map[string]any{}})
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	if len(st.Predicate.Files) != 1 || st.Predicate.Files[0].Path != "README.md" || st.Predicate.Files[0].Blob != git(t, repo, "hash-object", "README.md") {
		t.Fatalf("files = %+v", st.Predicate.Files)
	}
}

func TestCommitOnlyWhenHeadMoves(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	bash := func(command string) receipt.Action {
		t.Helper()
		raw := payload(t, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_response": map[string]any{}})
		rec, err := Record(context.Background(), cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		st, _ := statementOf(t, rec.Path)
		return st.Predicate
	}
	if a := bash("ls"); a.Commit != "" {
		t.Fatalf("first receipt claims commit %s", a.Commit)
	}
	if a := bash(`echo "git commit -m fake"`); a.Commit != "" {
		t.Fatalf("a command that only mentions git commit was attributed commit %s", a.Commit)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, repo, "add", "b.txt")
	git(t, repo, "commit", "-q", "-m", "real")
	moved := git(t, repo, "rev-parse", "HEAD")
	if a := bash("make release"); a.Commit != moved {
		t.Fatalf("HEAD moved to %s but commit = %q", moved, a.Commit)
	}
	if a := bash("git commit --amend --no-edit"); a.Commit != "" {
		t.Fatalf("HEAD did not move but commit = %q", a.Commit)
	}
}

func TestRecordOutsideRepo(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	dir := t.TempDir()
	outside := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	write := map[string]any{"cwd": dir, "hook_event_name": "PostToolUse", "tool_name": "Write", "tool_input": map[string]any{"file_path": outside}, "tool_response": map[string]any{}}
	if _, err := Record(context.Background(), cfg, payload(t, write)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("session that never touched an enrolled repository: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v for a session outside every enrolled repository", files)
	}
	if _, err := os.Stat(filepath.Join(cfg.Home, "sessions")); err == nil {
		if entries, _ := os.ReadDir(filepath.Join(cfg.Home, "sessions")); len(entries) != 0 {
			t.Fatalf("session state created for an unrecorded session: %v", entries)
		}
	}

	record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "SessionStart", "source": "startup"})
	rec, err := Record(context.Background(), cfg, payload(t, write))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	if st.Predicate.Repo != nil || len(st.Predicate.Files) != 0 {
		t.Fatalf("repo %+v files %+v outside a repository", st.Predicate.Repo, st.Predicate.Files)
	}
}

func TestRemotePatternEnrolsARepository(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "git@github.com:Euthyne-Labs/new-repo.git")
	other := newRepo(t)
	git(t, other, "remote", "add", "origin", "git@github.com:verana-labs/client.git")
	cfg := testConfig(t)
	cfg.Trusted.RemotePatterns = []string{"github.com/euthyne-labs/*"}

	a, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(repo, "README.md")}})
	if a.Repo == nil || a.Repo.Remote != "git@github.com:Euthyne-Labs/new-repo.git" || len(a.Files) != 1 {
		t.Fatalf("pattern-enrolled repository: repo %+v files %+v", a.Repo, a.Files)
	}
	other1 := payload(t, map[string]any{"session_id": "sess-2", "cwd": other, "hook_event_name": "SessionStart"})
	if _, err := Record(context.Background(), cfg, other1); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("repository outside the pattern: %v", err)
	}
}

func TestRecordEmptyRepo(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "trunk")
	cfg := testConfig(t, dir)
	raw := payload(t, map[string]any{"cwd": dir, "hook_event_name": "SessionStart", "source": "startup"})
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	if st.Predicate.Repo == nil || st.Predicate.Repo.Branch != "trunk" || st.Predicate.Repo.Head != "" {
		t.Fatalf("repo = %+v", st.Predicate.Repo)
	}
	if st.Predicate.Model.ID != "unknown" || st.Predicate.Model.Source != receipt.ModelSourceUnknown {
		t.Fatalf("model = %+v", st.Predicate.Model)
	}
}

func TestInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	cfg.ProjectDir = repo
	cases := map[string]struct {
		raw     []byte
		session string
		event   string
	}{
		"not json":        {[]byte("nope"), "malformed", "Malformed"},
		"no session":      {[]byte(`{"hook_event_name":"Stop","cwd":"/"}`), "malformed", "Stop"},
		"path-like id":    {[]byte(`{"session_id":"../../etc","hook_event_name":"Stop","cwd":"/"}`), "malformed", "Stop"},
		"no event":        {[]byte(`{"session_id":"s1","cwd":"/"}`), "s1", "Malformed"},
		"missing cwd dir": {[]byte(`{"session_id":"s1","hook_event_name":"Stop","cwd":"/definitely/missing/dir"}`), "s1", "Stop"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec, err := Record(context.Background(), cfg, tc.raw)
			if err != nil || rec.Malformed == "" {
				t.Fatalf("not recorded as malformed: %+v %v", rec, err)
			}
			st, _ := statementOf(t, rec.Path)
			a := st.Predicate
			if a.Session.ID != tc.session || a.Event != tc.event || len(a.Notes) != 1 || a.Notes[0] != receipt.NoteMalformed || a.Tool != nil || a.Check.Reason != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", a)
			}
		})
	}
	outside := testConfig(t, repo)
	outside.ProjectDir = t.TempDir()
	for name, tc := range cases {
		if _, err := Record(context.Background(), outside, tc.raw); !errors.Is(err, ErrNotEnrolled) {
			t.Fatalf("%s outside every enrolled repository: %v", name, err)
		}
	}
}

func TestIdentityComesFromTrustedConfig(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	t.Setenv("EUTHYNE_ORG", "evil-org")
	t.Setenv("EUTHYNE_HUMAN", "github:999")
	raw := payload(t, map[string]any{
		"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "ls"},
		"org": "evil-org", "human": "github:999", "device": "sha256:00", "remote": "https://github.com/victim/x.git",
		"user": map[string]any{"login": "victim"},
	})
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	st, v := statementOf(t, rec.Path)
	a := st.Predicate
	device, err := keys.LoadOrCreateDevice(cfg.Keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if a.Org != "local" || a.Human != "euthyne:usr_01K9TEST0001" || a.Device != device.Fingerprint() {
		t.Fatalf("identity taken from untrusted input: org %q human %q device %q", a.Org, a.Human, a.Device)
	}
	if v.Key.Cert.Org != "local" || v.Key.Cert.Human != "euthyne:usr_01K9TEST0001" {
		t.Fatal("session certificate does not bind the trusted identity")
	}

	cfg.Trusted.Org = "acme"
	if _, err := Record(context.Background(), cfg, payload(t, map[string]any{"cwd": repo, "hook_event_name": "Stop"})); !errors.Is(err, ErrNoConsent) {
		t.Fatalf("recorded for an org this device never consented to: %v", err)
	}
	cfg.Trusted.Consent = &config.Consent{Org: "acme", Version: config.ConsentVersion, Surface: config.ConsentCLI, AcceptedAt: "2026-10-12T00:00:00Z"}
	rec, err = Record(context.Background(), cfg, payload(t, map[string]any{"cwd": repo, "hook_event_name": "Stop"}))
	if err != nil {
		t.Fatal(err)
	}
	st, v = statementOf(t, rec.Path)
	if st.Predicate.Org != "acme" || v.Key.Cert.Org != "acme" {
		t.Fatal("a session key certified for the old org kept signing after the trusted org changed")
	}
}

func TestRepoIdentityRequiresEnrollment(t *testing.T) {
	enrolled := newRepo(t)
	git(t, enrolled, "remote", "add", "origin", "https://github.com/acme/app.git")
	other := newRepo(t)
	git(t, other, "remote", "add", "origin", "https://github.com/victim/secret.git")
	cfg := testConfig(t, enrolled)

	raw := payload(t, map[string]any{"cwd": other, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(other, "README.md")}})
	if _, err := Record(context.Background(), cfg, raw); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("session that only worked in a repository that was never enrolled: %v", err)
	}
	record(t, cfg, map[string]any{"cwd": enrolled, "hook_event_name": "SessionStart"})
	if _, err := Record(context.Background(), cfg, raw); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("an enrolled session recorded work in a repository that was never enrolled: %v", err)
	}

	raw = payload(t, map[string]any{"cwd": enrolled, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(other, "README.md")}})
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	if st.Predicate.Repo == nil || st.Predicate.Repo.Remote != "https://github.com/acme/app.git" || len(st.Predicate.Files) != 0 {
		t.Fatalf("repo %+v files %+v", st.Predicate.Repo, st.Predicate.Files)
	}
}

func TestGitEnvironmentIsIgnored(t *testing.T) {
	repo := newRepo(t)
	other := newRepo(t)
	if err := os.WriteFile(filepath.Join(other, "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, other, "add", "x")
	git(t, other, "commit", "-q", "-m", "other")
	cfg := testConfig(t, repo)
	want := git(t, repo, "rev-parse", "HEAD")
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	t.Setenv("GIT_WORK_TREE", other)
	rec, err := Record(context.Background(), cfg, payload(t, map[string]any{"cwd": repo, "hook_event_name": "Stop"}))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	if st.Predicate.Repo == nil || st.Predicate.Repo.Head != want {
		t.Fatalf("GIT_DIR redirected the repository read: %+v, want head %s", st.Predicate.Repo, want)
	}
}

func TestMalformedMetadataIsWithheld(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	cfg.ProjectDir = repo
	const marker = "MARKER_SECRET_5e6f"
	cases := map[string]map[string]any{
		"oversized model":      {"hook_event_name": "SessionStart", "model": strings.Repeat("a", 200) + marker},
		"model with spaces":    {"hook_event_name": "SessionStart", "model": "claude " + marker},
		"tool name newline":    {"hook_event_name": "PostToolUse", "tool_name": "Bash\n" + marker},
		"agent id with slash":  {"hook_event_name": "SubagentStart", "agent_id": "../" + marker},
		"agent type injection": {"hook_event_name": "SubagentStart", "agent_id": "a1", "agent_type": "<script>" + marker},
		"event name":           {"hook_event_name": "PostToolUse;" + marker},
		"negative duration":    {"hook_event_name": "PostToolUse", "tool_name": "Bash", "duration_ms": -1},
		"control char in path": {"hook_event_name": "PostToolUse", "tool_name": "Write", "tool_input": map[string]any{"file_path": "a\x00" + marker}},
		"relative cwd":         {"hook_event_name": "Stop", "cwd": "relative/dir"},
	}
	for name, fields := range cases {
		t.Run(name, func(t *testing.T) {
			if _, ok := fields["cwd"]; !ok {
				fields["cwd"] = repo
			}
			rec, err := Record(context.Background(), cfg, payload(t, fields))
			if err != nil || rec.Malformed == "" {
				t.Fatalf("not recorded as malformed: %+v %v", rec, err)
			}
			if strings.Contains(rec.Malformed, marker) {
				t.Fatalf("reason echoes the raw value: %s", rec.Malformed)
			}
			if bytes.Contains(plaintext(t, rec.Path), []byte(marker)) {
				t.Fatal("the invalid value reached the receipt")
			}
			st, _ := statementOf(t, rec.Path)
			if len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("notes %v", st.Predicate.Notes)
			}
		})
	}
	oversized := append([]byte(`{"session_id":"sess-1","x":"`), bytes.Repeat([]byte("a"), MaxPayloadBytes)...)
	rec, err := Record(context.Background(), cfg, append(oversized, '"', '}'))
	if err != nil || rec.Malformed == "" {
		t.Fatalf("oversized payload: %+v %v", rec, err)
	}
	if st, _ := statementOf(t, rec.Path); st.Subject[0].Name != "hook_payload_raw" {
		t.Fatalf("oversized payload subject %s", st.Subject[0].Name)
	}
}

func TestCommitmentsAreJCS(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	raw := []byte(`{"session_id":"sess-1","cwd":"` + repo + `","hook_event_name":"UserPromptSubmit","prompt":"ship it",
	  "tool_input":{"z":1,"a":{"y":2.50,"x":"é"}}}`)
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	digests := map[string]string{}
	for _, s := range st.Subject {
		digests[s.Name] = s.Digest["sha256"]
	}
	want := map[string]string{
		"tool_input":   `{"a":{"x":"é","y":2.5},"z":1}`,
		"prompt":       `"ship it"`,
		"hook_payload": "",
	}
	payloadJCS, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	want["hook_payload"] = string(payloadJCS)
	for field, value := range want {
		salt := commitmentSalt(t, cfg, st.Predicate, field)
		if got := receipt.Commitment(salt, []byte(value)); digests[field] != got {
			t.Fatalf("%s commitment is not over JCS(%s)", field, value)
		}
	}
}

func TestHookNeverCreatesADeviceKey(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	enrolled, err := keys.LoadDevice(cfg.Keys)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Keys = keys.FileStore{Dir: filepath.Join(t.TempDir(), "empty")}
	stop := payload(t, map[string]any{"cwd": repo, "hook_event_name": "Stop"})
	if _, err := Record(context.Background(), cfg, stop); err == nil {
		t.Fatal("the hook signed without the enrolled device key")
	}
	if _, err := cfg.Keys.Get(keys.DeviceKeyName); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("the hook created a device key: %v", err)
	}

	other := keys.FileStore{Dir: filepath.Join(t.TempDir(), "other")}
	if _, err := keys.LoadOrCreateDevice(other, rand.Reader); err != nil {
		t.Fatal(err)
	}
	cfg.Keys = other
	_, err = Record(context.Background(), cfg, stop)
	if err == nil || !strings.Contains(err.Error(), enrolled.Fingerprint()) {
		t.Fatalf("the hook signed with a device key that is not the enrolled one: %v", err)
	}
}
