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

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	codexSession    = "01a14eab-8e69-74f0-972a-92c9e5b00e71"
	codexRolloutRel = "sessions/2026/10/18/rollout-2026-10-18T13-00-28-01a14eab-8e69-74f0-972a-92c9e5b00e71.jsonl"
)

func codexTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "codex-user")
	cfg.Harness = HarnessCodex
	cfg.Codex = mandate.CodexPaths{Home: home, CodexHome: filepath.Join(home, ".codex"), ManagedDir: filepath.Join(cfg.Home, "codex-managed")}
	return cfg
}

func codexFixture(t *testing.T, name, repo string, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "codex", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.NewReplacer("${REPO}", repo, "${CODEX_HOME}", cfg.Codex.CodexHome).Replace(string(raw)))
}

func installRollout(t *testing.T, cfg Config, repo string) string {
	t.Helper()
	path := filepath.Join(cfg.Codex.CodexHome, filepath.FromSlash(codexRolloutRel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, codexFixture(t, "rollout.jsonl", repo, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func recordCodex(t *testing.T, cfg Config, raw []byte) (receipt.Action, receipt.Statement, Recorded) {
	t.Helper()
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	return st.Predicate, st, rec
}

func TestCodexFixturesMatchTheEmbeddedSchemas(t *testing.T) {
	fixtures, err := filepath.Glob(filepath.Join("testdata", "codex", "[0-9]*.json"))
	if err != nil || len(fixtures) != 13 {
		t.Fatalf("fixtures %v %v", fixtures, err)
	}
	kebab := map[string]string{
		"SessionStart": "session-start", "UserPromptSubmit": "user-prompt-submit", "PreToolUse": "pre-tool-use", "PostToolUse": "post-tool-use",
		"PermissionRequest": "permission-request", "SubagentStart": "subagent-start", "SubagentStop": "subagent-stop", "Stop": "stop",
		"Interrupt": "interrupt", "SessionEnd": "session-end",
	}
	for _, f := range fixtures {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		event, _ := payload["hook_event_name"].(string)
		checked := 0
		for _, schema := range []string{
			filepath.Join("testdata", "codex", "schema-0.144.6", kebab[event]+".command.input.json"),
			filepath.Join("testdata", "codex", "schema-0.163.0", kebab[event]+".command.input.schema.json"),
		} {
			sraw, err := os.ReadFile(schema)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			var s struct {
				Required   []string                   `json:"required"`
				Properties map[string]json.RawMessage `json:"properties"`
			}
			if err := json.Unmarshal(sraw, &s); err != nil {
				t.Fatal(err)
			}
			for _, field := range s.Required {
				if _, ok := payload[field]; !ok {
					t.Errorf("%s lacks %s required by %s", filepath.Base(f), field, schema)
				}
			}
			for field := range payload {
				if _, ok := s.Properties[field]; !ok {
					t.Errorf("%s has %s, unknown to %s", filepath.Base(f), field, schema)
				}
			}
			checked++
		}
		if checked == 0 {
			t.Errorf("%s: no schema for %s", filepath.Base(f), event)
		}
	}
}

func TestCodexRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/codex-live.git")
	cfg := codexTestConfig(t, repo)
	installRollout(t, cfg, repo)
	markers := []string{"run echo then patch the readme", "hello-from-mock", "written by the mock model", "Updated the following files"}

	steps := []string{"01-session-start.json", "02-user-prompt-submit.json", "04-post-tool-use-bash.json", "06-post-tool-use-apply-patch.json", "07-stop.json"}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "turn.end"}
	var actions []receipt.Action
	prev := ""
	for i, name := range steps {
		if name == "06-post-tool-use-apply-patch.json" {
			if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("written by the mock model\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello!\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, _, rec := recordCodex(t, cfg, codexFixture(t, name, repo, cfg))
		if rec.Malformed != "" {
			t.Fatalf("%s recorded as malformed: %s", name, rec.Malformed)
		}
		if a.Harness.Name != "codex" || a.Event == "" || a.EventType != wantTypes[i] || a.Session.ID != codexSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "gpt-5.2-codex" || a.Model.Source != receipt.ModelSourceHook {
			t.Fatalf("%s: model %+v", name, a.Model)
		}
		if a.PermissionMode == nil || a.PermissionMode.Raw != "bypassPermissions" || a.PermissionMode.Normalized != "bypass" {
			t.Fatalf("%s: mode %+v", name, a.PermissionMode)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/codex-live.git" {
			t.Fatalf("%s: mandate %+v check %+v repo %+v", name, a.Mandate, a.Check, a.Repo)
		}
		for _, m := range markers {
			if bytes.Contains(plaintext(t, rec.Path), []byte(m)) {
				t.Fatalf("%q from %s reached the receipt", m, name)
			}
		}
		_, v := statementOf(t, rec.Path)
		prev = v.Digest.String()
		actions = append(actions, a)
	}

	bash, patch := actions[2], actions[3]
	if bash.Tool == nil || bash.Tool.Name != "Bash" || bash.Tool.Kind != "shell" || bash.Tool.UseID != "call_shell" || bash.Tool.Outcome != "" {
		t.Fatalf("bash tool %+v", bash.Tool)
	}
	if bash.Check.Result != receipt.CheckIn || bash.Check.Source != mandate.SourceMode {
		t.Fatalf("bash under bypassPermissions: check %+v", bash.Check)
	}
	if patch.Tool == nil || patch.Tool.Name != "apply_patch" || patch.Tool.Kind != "edit" || patch.Tool.UseID != "call_patch" {
		t.Fatalf("patch tool %+v", patch.Tool)
	}
	wantFiles := []receipt.File{
		{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")},
		{Path: "README.md", Blob: git(t, repo, "hash-object", "README.md")},
	}
	if !slices.Equal(patch.Files, wantFiles) {
		t.Fatalf("patch files %+v, want %+v", patch.Files, wantFiles)
	}

	first := actions[0]
	if first.Usage == nil || first.Usage.TokensIn != 3000 || first.Usage.TokensCacheRead != 600 || first.Usage.TokensOut != 120 || first.Usage.CostUSD != 0 || first.Usage.Source != UsageSourceRollout || !slices.Equal(first.Usage.Models, []string{"gpt-5.2-codex"}) {
		t.Fatalf("usage from the rollout %+v", first.Usage)
	}
	for _, a := range actions[1:] {
		if a.Usage != nil {
			t.Fatalf("%s carries usage %+v while the rollout did not move", a.Event, a.Usage)
		}
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", codexSession)
	if err != nil || len(recs) == 0 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Credential.CredentialSubject.Harness.Name != "codex" || signed.Credential.CredentialSubject.PermissionMode.Raw != "bypassPermissions" {
		t.Fatalf("mandate subject %+v", signed.Credential.CredentialSubject)
	}
}

func TestCodexUsageDeltasFollowTheRollout(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	rollout := installRollout(t, cfg, repo)
	recordCodex(t, cfg, codexFixture(t, "01-session-start.json", repo, cfg))
	more := `{"timestamp":"2026-10-18T11:01:00.000Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":5000,"cached_input_tokens":1000,"cache_write_input_tokens":50,"output_tokens":300,"reasoning_output_tokens":40,"total_tokens":5300},"last_token_usage":{},"model_context_window":258400},"rate_limits":null}}` + "\n"
	f, err := os.OpenFile(rollout, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(more); err != nil {
		t.Fatal(err)
	}
	f.Close()
	a, _, _ := recordCodex(t, cfg, codexFixture(t, "07-stop.json", repo, cfg))
	if a.Usage == nil || a.Usage.TokensIn != 950 || a.Usage.TokensCacheRead != 400 || a.Usage.TokensCacheWrite != 50 || a.Usage.TokensOut != 180 {
		t.Fatalf("delta %+v", a.Usage)
	}
	if a.Usage.Totals == nil || a.Usage.Totals.TokensIn != 3950 || a.Usage.Totals.TokensOut != 300 {
		t.Fatalf("totals %+v", a.Usage.Totals)
	}
}

func TestCodexRemainingEvents(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	recordCodex(t, cfg, codexFixture(t, "01-session-start.json", repo, cfg))

	perm, _, _ := recordCodex(t, cfg, codexFixture(t, "08-permission-request-bash.json", repo, cfg))
	if perm.EventType != "permission.decision" || perm.Tool == nil || perm.Tool.Kind != "shell" || perm.Tool.Outcome != "" || perm.PermissionMode.Normalized != "ask" {
		t.Fatalf("permission request %q tool %+v mode %+v", perm.EventType, perm.Tool, perm.PermissionMode)
	}
	mcp, st, _ := recordCodex(t, cfg, codexFixture(t, "09-post-tool-use-mcp.json", repo, cfg))
	if mcp.Tool == nil || mcp.Tool.Kind != "mcp" || mcp.Tool.MCP == nil || mcp.Tool.MCP.Server != "filesystem" || mcp.Tool.MCP.Tool != "read_file" {
		t.Fatalf("mcp tool %+v", mcp.Tool)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,tool_input,tool_response" {
		t.Fatalf("mcp subjects %s", got)
	}
	start, _, _ := recordCodex(t, cfg, codexFixture(t, "10-subagent-start.json", repo, cfg))
	stop, _, _ := recordCodex(t, cfg, codexFixture(t, "11-subagent-stop.json", repo, cfg))
	for _, a := range []receipt.Action{start, stop} {
		if a.Agent == nil || a.Agent.ID != "01a14eac-1f20-7c11-b0d2-6a3e4f5a6b7c" || a.Agent.Type != "explorer" || !strings.HasPrefix(a.EventType, "subagent.") {
			t.Fatalf("%s agent %+v type %q", a.Event, a.Agent, a.EventType)
		}
	}
	interrupt, _, _ := recordCodex(t, cfg, codexFixture(t, "12-interrupt.json", repo, cfg))
	if interrupt.EventType != "turn.end" || interrupt.Event != "Interrupt" {
		t.Fatalf("interrupt %q %q", interrupt.Event, interrupt.EventType)
	}
	end, _, _ := recordCodex(t, cfg, codexFixture(t, "13-session-end.json", repo, cfg))
	if end.EventType != "session.end" || end.Model.ID != "gpt-5.2-codex" || end.PermissionMode.Raw != "default" {
		t.Fatalf("session end %q model %+v mode %+v", end.EventType, end.Model, end.PermissionMode)
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(codexSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived SessionEnd: %v", err)
	}
}

func TestCodexMandateFromConfigAndRules(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	if err := os.MkdirAll(filepath.Join(cfg.Codex.CodexHome, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	config := "approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n\n[mcp_servers.github]\ncommand = \"npx\"\nenv = { GITHUB_TOKEN = \"MARKER_CODEX_TOKEN_42\" }\n"
	if err := os.WriteFile(filepath.Join(cfg.Codex.CodexHome, "config.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Codex.CodexHome, "rules", "default.rules"), []byte(`prefix_rule(pattern = ["git", "push"], decision = "prompt")`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, _ := recordCodex(t, cfg, codexFixture(t, "08-permission-request-bash.json", repo, cfg))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonNoRule {
		t.Fatalf("check %+v", a.Check)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", codexSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte("MARKER_CODEX_TOKEN_42")) || bytes.Contains(recs[0].Credential, []byte("npx")) {
		t.Fatal("an MCP secret or command reached the mandate")
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	s := signed.Credential.CredentialSubject
	if s.DefaultMode != "on-request" || !s.Sandbox.Enabled || len(s.MCPServers) != 1 || s.MCPServers[0].Name != "github" || !slices.Equal(s.Rules.Ask, []string{`prefix_rule(pattern = ["git", "push"], decision = "prompt")`}) {
		t.Fatalf("subject %+v", s)
	}
	ids := []string{}
	for _, r := range signed.Credential.RelatedResource {
		ids = append(ids, r.ID)
	}
	if !slices.Equal(ids, []string{"urn:euthyne:settings:codex:user", "urn:euthyne:settings:codex:policy:config.toml", "urn:euthyne:settings:codex:rules:user/default.rules"}) {
		t.Fatalf("related resources %v", ids)
	}
}

func TestCodexInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	cfg.ProjectDir = repo
	const marker = "MARKER_CODEX_BAD_77"
	cases := map[string]string{
		"not json":         "nope " + marker,
		"model object":     `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"Stop","model":["` + marker + `"]}`,
		"model with space": `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"Stop","model":"gpt 5 ` + marker + `"}`,
		"turn id slash":    `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"Stop","turn_id":"../` + marker + `"}`,
		"transcript type":  `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"Stop","transcript_path":7}`,
		"tool name":        `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"PostToolUse","tool_name":"Bash\n` + marker + `"}`,
		"relative patch":   `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"PostToolUse","tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Add File: a` + "\\u0000" + marker + `\n*** End Patch\n"}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			rec, err := Record(context.Background(), cfg, []byte(raw))
			if err != nil || rec.Malformed == "" {
				t.Fatalf("not recorded as malformed: %+v %v", rec, err)
			}
			if strings.Contains(rec.Malformed, marker) || bytes.Contains(plaintext(t, rec.Path), []byte(marker)) {
				t.Fatal("the invalid value reached the reason or the receipt")
			}
			st, _ := statementOf(t, rec.Path)
			if st.Predicate.Harness.Name != "codex" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
		})
	}
}

func TestCodexOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := codexTestConfig(t, enrolled)
	if _, err := Record(context.Background(), cfg, codexFixture(t, "01-session-start.json", other, cfg)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("codex session in a repository that was never enrolled: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v", files)
	}
}

func TestCodexTranscriptOutsideCodexHomeIsNotRead(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	elsewhere := filepath.Join(t.TempDir(), "rollout.jsonl")
	if err := os.WriteFile(elsewhere, codexFixture(t, "rollout.jsonl", repo, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := codexFixture(t, "13-session-end.json", repo, cfg)
	raw = bytes.Replace(raw, []byte(filepath.Join(cfg.Codex.CodexHome, filepath.FromSlash(codexRolloutRel))), []byte(elsewhere), 1)
	a, _, _ := recordCodex(t, cfg, raw)
	if a.Usage != nil || a.Model.Source != receipt.ModelSourceUnknown {
		t.Fatalf("read a transcript outside the Codex home: usage %+v model %+v", a.Usage, a.Model)
	}
	if got := rolloutModel(filepath.Join(cfg.Codex.CodexHome, "sessions", "..", "..", "x.jsonl"), cfg.Codex.CodexHome); got != "" {
		t.Fatal("followed a path out of the sessions dir")
	}
}

func TestPatchPaths(t *testing.T) {
	patch := "*** Begin Patch\n*** Update File: src/a.go\n*** Move to: src/b.go\n@@\n-x\n+y\n*** Delete File: old.txt\r\n*** Add File: /abs/new.txt\n+z\n*** Update File: src/a.go\n*** End Patch\n"
	got := codexPaths(codexToolPatch, map[string]any{"command": patch}, "/repo")
	var values []string
	for _, p := range got {
		values = append(values, p.value)
	}
	if !slices.Equal(values, []string{"/repo/src/a.go", "/repo/src/b.go", "/repo/old.txt", "/abs/new.txt"}) {
		t.Fatalf("patch paths %v", values)
	}
	if codexPaths("Bash", map[string]any{"command": patch}, "/repo") != nil {
		t.Fatal("a shell command was read as a patch")
	}
}

func TestCodexIncompleteMandateMakesChecksUnknown(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	if err := os.MkdirAll(filepath.Join(cfg.Codex.CodexHome, "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Codex.CodexHome, "rules", "default.rules"), []byte("RM = \"forbidden\"\nprefix_rule(pattern = [\"rm\"], decision = RM)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, _ := recordCodex(t, cfg, codexFixture(t, "04-post-tool-use-bash.json", repo, cfg))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable {
		t.Fatalf("bypassPermissions under a mandate with an unreadable rules file: %+v", a.Check)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", codexSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil || signed.Credential.CredentialSubject.Rules.Verbatim {
		t.Fatalf("the mandate claims a complete rule set: %+v %v", signed.Credential.CredentialSubject.Rules, err)
	}
}

func TestCodexTurnContextIsTheEffectiveSandbox(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	rollout := installRollout(t, cfg, repo)
	if err := os.MkdirAll(cfg.Codex.CodexHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Codex.CodexHome, "config.toml"), []byte("approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	yolo := `{"timestamp":"2026-10-18T11:02:00.000Z","type":"turn_context","payload":{"turn_id":"t2","cwd":"` + repo + `","approval_policy":"never","sandbox_policy":{"type":"danger-full-access"},"model":"gpt-5.2-codex"}}` + "\n"
	f, err := os.OpenFile(rollout, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(yolo); err != nil {
		t.Fatal(err)
	}
	f.Close()
	recordCodex(t, cfg, codexFixture(t, "02-user-prompt-submit.json", repo, cfg))
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", codexSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	s := signed.Credential.CredentialSubject
	if s.DefaultMode != "never" || s.Sandbox.Enabled {
		t.Fatalf("a --yolo turn signed as config.toml's sandbox: mode %q sandbox %+v", s.DefaultMode, s.Sandbox)
	}
}

func TestCodexSubagentEventsDoNotMixRollouts(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	installRollout(t, cfg, repo)
	first, _, _ := recordCodex(t, cfg, codexFixture(t, "01-session-start.json", repo, cfg))
	if first.Usage == nil {
		t.Fatal("no usage from the parent rollout")
	}
	sub, _, _ := recordCodex(t, cfg, codexFixture(t, "10-subagent-start.json", repo, cfg))
	if sub.Usage != nil {
		t.Fatalf("a subagent event carried usage %+v", sub.Usage)
	}
}

func TestCodexModelRecoversFromAnUnknownStart(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	end := codexFixture(t, "13-session-end.json", repo, cfg)
	a, _, _ := recordCodex(t, cfg, end)
	if a.Model.Source != receipt.ModelSourceUnknown {
		t.Fatalf("model %+v before the rollout exists", a.Model)
	}
	installRollout(t, cfg, repo)
	a, _, _ = recordCodex(t, cfg, end)
	if a.Model.ID != "gpt-5.2-codex" || a.Model.Source != receipt.ModelSourceTranscript {
		t.Fatalf("model stuck at %+v", a.Model)
	}
}
