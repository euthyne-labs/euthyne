package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	antigravitySession       = "4e999e5a-2203-413d-a4ac-76c45c167ea8"
	antigravityTranscriptRel = "antigravity-cli/brain/" + antigravitySession + "/.system_generated/logs/transcript_full.jsonl"
)

func antigravityTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "antigravity-user")
	cfg.Harness = HarnessAntigravity
	cfg.Antigravity = AntigravityPaths{Home: home, GeminiDir: filepath.Join(home, ".gemini")}
	return cfg
}

func antigravityFixture(t *testing.T, name, repo string, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "antigravity", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.NewReplacer("${REPO}", repo, "${GEMINI}", cfg.Antigravity.GeminiDir).Replace(string(raw)))
}

func installAntigravityTranscript(t *testing.T, cfg Config, repo string) {
	t.Helper()
	path := filepath.Join(cfg.Antigravity.GeminiDir, filepath.FromSlash(antigravityTranscriptRel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, antigravityFixture(t, "transcript_full.jsonl", repo, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeAntigravitySettings(t *testing.T, cfg Config, body string) {
	t.Helper()
	path := filepath.Join(cfg.Antigravity.GeminiDir, "antigravity-cli", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordAntigravity(t *testing.T, cfg Config, event string, raw []byte) (receipt.Action, Recorded) {
	t.Helper()
	cfg.Event = event
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Malformed != "" {
		t.Fatalf("%s recorded as malformed: %s", event, rec.Malformed)
	}
	st, _ := statementOf(t, rec.Path)
	return st.Predicate, rec
}

func TestAntigravityRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/antigravity-live.git")
	cfg := antigravityTestConfig(t, repo)
	installAntigravityTranscript(t, cfg, repo)
	writeAntigravitySettings(t, cfg, `{"model":"Gemini 3.8 Flash","toolPermission":"always-proceed","permissions":{"allow":["command(ls)"]},"trustedWorkspaces":["/MARKER_TRUSTED_WS"]}`)
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	markers := []string{"Create notes.txt containing", "Update hello to hello!", "Listing files"}

	steps := []struct{ file, event, typ string }{
		{"01-session-start.json", "SessionStart", "session.start"},
		{"02-post-tool-use-view-file.json", "PostToolUse", "tool.post"},
		{"03-post-tool-use-write-to-file.json", "PostToolUse", "tool.post"},
		{"04-post-tool-use-replace-file-content.json", "PostToolUse", "tool.post"},
		{"05-post-tool-use-run-command.json", "PostToolUse", "tool.post"},
		{"06-stop.json", "Stop", "turn.end"},
	}
	var actions []receipt.Action
	prev := ""
	for _, s := range steps {
		a, rec := recordAntigravity(t, cfg, s.event, antigravityFixture(t, s.file, repo, cfg))
		if a.Harness.Name != "antigravity" || a.Event != s.event || a.EventType != s.typ || a.Session.ID != antigravitySession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", s.file, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "gemini-3.8-flash-high" || a.Model.Source != receipt.ModelSourceHook {
			t.Fatalf("%s: model %+v", s.file, a.Model)
		}
		if a.PermissionMode == nil || a.PermissionMode.Raw != "always-proceed" {
			t.Fatalf("%s: mode %+v", s.file, a.PermissionMode)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/antigravity-live.git" {
			t.Fatalf("%s: mandate %+v check %+v repo %+v", s.file, a.Mandate, a.Check, a.Repo)
		}
		if a.Check.Result != receipt.CheckUnknown {
			t.Fatalf("%s: Antigravity rules are not evaluated, check %+v", s.file, a.Check)
		}
		for _, m := range markers {
			if bytes.Contains(plaintext(t, rec.Path), []byte(m)) {
				t.Fatalf("%q from %s reached the receipt", m, s.file)
			}
		}
		_, v := statementOf(t, rec.Path)
		prev = v.Digest.String()
		actions = append(actions, a)
	}

	view, write, replace, run := actions[1], actions[2], actions[3], actions[4]
	if view.Tool == nil || view.Tool.Name != "view_file" || view.Tool.Kind != "read" || view.Tool.Outcome != receipt.OutcomeOK {
		t.Fatalf("view tool %+v", view.Tool)
	}
	if write.Tool == nil || write.Tool.Kind != "edit" || !slices.Equal(write.Files, []receipt.File{{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")}}) {
		t.Fatalf("write tool %+v files %+v", write.Tool, write.Files)
	}
	if replace.Tool == nil || replace.Tool.Kind != "edit" || !slices.Equal(replace.Files, []receipt.File{{Path: "README.md", Blob: git(t, repo, "hash-object", "README.md")}}) {
		t.Fatalf("replace tool %+v files %+v", replace.Tool, replace.Files)
	}
	if run.Tool == nil || run.Tool.Name != "run_command" || run.Tool.Kind != "shell" || len(run.Files) != 0 {
		t.Fatalf("run tool %+v", run.Tool)
	}

	first := actions[0]
	if first.Usage == nil || first.Usage.TokensIn != 67199 || first.Usage.TokensOut != 1433 || first.Usage.CostUSD != 0 || first.Usage.Source != UsageSourceAntigravity {
		t.Fatalf("usage from the transcript %+v", first.Usage)
	}
	for _, a := range actions[1:] {
		if a.Usage != nil {
			t.Fatalf("%s carries usage %+v while the transcript did not move", a.Event, a.Usage)
		}
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", antigravitySession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte("MARKER_TRUSTED_WS")) {
		t.Fatal("a settings value outside the permissions reached the mandate")
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	subject := signed.Credential.CredentialSubject
	if subject.Harness.Name != "antigravity" || subject.DefaultMode != "always-proceed" || subject.Rules.Verbatim || !slices.Equal(subject.Rules.Allow, []string{"command(ls)"}) {
		t.Fatalf("mandate subject %+v", subject)
	}
	if len(signed.Credential.RelatedResource) != 1 || signed.Credential.RelatedResource[0].ID != "urn:euthyne:settings:antigravity:antigravity-cli" {
		t.Fatalf("related resources %+v", signed.Credential.RelatedResource)
	}
}

func TestAntigravityFailedToolIsAnError(t *testing.T) {
	repo := newRepo(t)
	cfg := antigravityTestConfig(t, repo)
	var p map[string]any
	if err := json.Unmarshal(antigravityFixture(t, "05-post-tool-use-run-command.json", repo, cfg), &p); err != nil {
		t.Fatal(err)
	}
	p["error"] = "command failed"
	raw, _ := json.Marshal(p)
	a, _ := recordAntigravity(t, cfg, "PostToolUse", raw)
	if a.Tool == nil || a.Tool.Outcome != receipt.OutcomeError {
		t.Fatalf("tool %+v", a.Tool)
	}
}

func TestAntigravityInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := antigravityTestConfig(t, repo)
	cfg.HookDir = filepath.Join(repo, ".agents")
	if err := os.Mkdir(cfg.HookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const marker = "MARKER_AGY_BAD_77"
	good := string(antigravityFixture(t, "06-stop.json", repo, cfg))
	cases := map[string]struct{ event, raw string }{
		"not json":           {"Stop", "nope " + marker},
		"unknown event":      {"Pre" + marker, good},
		"relative workspace": {"Stop", `{"conversationId":"c1","workspacePaths":["` + marker + `"]}`},
		"no workspace":       {"Stop", `{"conversationId":"c1","modelName":"` + marker + `"}`},
		"model with space":   {"Stop", `{"conversationId":"c1","workspacePaths":["` + repo + `"],"modelName":"gemini 3 ` + marker + `"}`},
		"tool name":          {"PostToolUse", `{"conversationId":"c1","workspacePaths":["` + repo + `"],"toolCall":{"name":"run\n` + marker + `","args":{}}}`},
		"termination reason": {"Stop", `{"conversationId":"c1","workspacePaths":["` + repo + `"],"terminationReason":"../` + marker + `"}`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := cfg
			cfg.Event = c.event
			rec, err := Record(context.Background(), cfg, []byte(c.raw))
			if err != nil || rec.Malformed == "" {
				t.Fatalf("not recorded as malformed: %+v %v", rec, err)
			}
			if strings.Contains(rec.Malformed, marker) || bytes.Contains(plaintext(t, rec.Path), []byte(marker)) {
				t.Fatal("the invalid value reached the reason or the receipt")
			}
			st, _ := statementOf(t, rec.Path)
			if st.Predicate.Harness.Name != "antigravity" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
		})
	}
}

func TestAntigravityOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := antigravityTestConfig(t, enrolled)
	cfg.Event = "SessionStart"
	if _, err := Record(context.Background(), cfg, antigravityFixture(t, "01-session-start.json", other, cfg)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("antigravity session in a repository that was never enrolled: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v", files)
	}
}

func TestAntigravityTranscriptOutsideGeminiDirIsNotRead(t *testing.T) {
	repo := newRepo(t)
	cfg := antigravityTestConfig(t, repo)
	elsewhere := filepath.Join(t.TempDir(), "brain", antigravitySession, "transcript_full.jsonl")
	if err := os.MkdirAll(filepath.Dir(elsewhere), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(elsewhere, antigravityFixture(t, "transcript_full.jsonl", repo, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := antigravityFixture(t, "06-stop.json", repo, cfg)
	raw = bytes.Replace(raw, []byte(filepath.Join(cfg.Antigravity.GeminiDir, filepath.FromSlash(antigravityTranscriptRel))), []byte(elsewhere), 1)
	a, _ := recordAntigravity(t, cfg, "Stop", raw)
	if a.Usage != nil {
		t.Fatalf("read a transcript outside the Gemini dir: usage %+v", a.Usage)
	}
	sneaky := filepath.Join(cfg.Antigravity.GeminiDir, "antigravity-cli", "brain", "..", "..", "x", "transcript_full.jsonl")
	if _, ok := antigravityUsage(sneaky, cfg.Antigravity.GeminiDir); ok {
		t.Fatal("followed a path out of the brain dir")
	}
}
