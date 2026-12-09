package capture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	grokSession = "01a15381-b3d8-7420-a56e-7ef991a9cbcc"
	grokChild   = "01a15385-41e7-70c0-9e76-137a352e0e4d"
)

func grokTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "grok-user")
	cfg.Harness = HarnessGrok
	cfg.Grok = mandate.GrokPaths{
		Home:       home,
		GrokHome:   filepath.Join(home, ".grok"),
		ManagedDir: filepath.Join(cfg.Home, "grok-managed"),
		Claude:     mandate.Paths{Home: home, UserDir: filepath.Join(home, ".claude")},
	}
	return cfg
}

func grokFixture(t *testing.T, name, repo string, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "grok", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.NewReplacer("${REPO}", repo, "${GROK_HOME}", cfg.Grok.GrokHome).Replace(string(raw)))
}

func installGrokUsage(t *testing.T, cfg Config, session string) {
	t.Helper()
	dir := filepath.Join(cfg.Grok.GrokHome, "sessions", "%2Frepo", session)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "grok", "usage.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "usage.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGrokRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/grok-live.git")
	cfg := grokTestConfig(t, repo)
	installGrokUsage(t, cfg, grokSession)
	markers := []string{"Run the shell command", "hello grok", "exit: 0", "done"}

	steps := []string{"01-session-start.json", "02-user-prompt-submit.json", "04-post-tool-use-shell.json", "06-post-tool-use-write.json", "07-stop.json", "08-session-end.json"}
	wantEvents := []string{"SessionStart", "UserPromptSubmit", "PostToolUse", "PostToolUse", "Stop", "SessionEnd"}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "turn.end", "session.end"}
	var actions []receipt.Action
	prev := ""
	for i, name := range steps {
		if name == "06-post-tool-use-write.json" {
			if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello grok\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, _, rec := recordCodex(t, cfg, grokFixture(t, name, repo, cfg))
		if rec.Malformed != "" {
			t.Fatalf("%s recorded as malformed: %s", name, rec.Malformed)
		}
		if a.Harness.Name != "grok-build" || a.Event != wantEvents[i] || a.EventType != wantTypes[i] || a.Session.ID != grokSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		wantModel := receipt.Model{ID: "grok-4.7-build", Source: receipt.ModelSourceTranscript}
		if i < 2 {
			wantModel = receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}
		}
		if a.Model != wantModel {
			t.Fatalf("%s: model %+v, want %+v", name, a.Model, wantModel)
		}
		if a.PermissionMode == nil || a.PermissionMode.Raw != "auto" || a.PermissionMode.Normalized != "auto" {
			t.Fatalf("%s: mode %+v", name, a.PermissionMode)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/grok-live.git" || a.Agent != nil {
			t.Fatalf("%s: mandate %+v check %+v repo %+v agent %+v", name, a.Mandate, a.Check, a.Repo, a.Agent)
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

	shell, write := actions[2], actions[3]
	if shell.Tool == nil || shell.Tool.Name != "run_terminal_command" || shell.Tool.Kind != "shell" || shell.Tool.Outcome != receipt.OutcomeOK || shell.Tool.DurationMS == nil || *shell.Tool.DurationMS != 1944 {
		t.Fatalf("shell tool %+v", shell.Tool)
	}
	if shell.Check.Result != receipt.CheckIn || shell.Check.Source != mandate.SourceMode {
		t.Fatalf("shell under auto: check %+v", shell.Check)
	}
	if write.Tool == nil || write.Tool.Name != "write" || write.Tool.Kind != "edit" {
		t.Fatalf("write tool %+v", write.Tool)
	}
	if want := []receipt.File{{Path: "README.md", Blob: git(t, repo, "hash-object", "README.md")}}; !slices.Equal(write.Files, want) {
		t.Fatalf("write files %+v, want %+v", write.Files, want)
	}

	for _, a := range actions[:2] {
		if a.Usage != nil {
			t.Fatalf("%s carries usage %+v without a transcript path", a.Event, a.Usage)
		}
	}
	first := actions[2]
	if first.Usage == nil || first.Usage.TokensIn != 25930 || first.Usage.TokensCacheRead != 68352 || first.Usage.TokensOut != 510 || first.Usage.Requests != 3 || first.Usage.CostUSD != 0.030292 || first.Usage.Source != UsageSourceGrok || !slices.Equal(first.Usage.Models, []string{"grok-4.7-build"}) {
		t.Fatalf("usage from the usage file %+v", first.Usage)
	}
	for _, a := range actions[3:] {
		if a.Usage != nil {
			t.Fatalf("%s carries usage %+v while the usage file did not move", a.Event, a.Usage)
		}
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(grokSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived SessionEnd: %v", err)
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", grokSession)
	if err != nil || len(recs) == 0 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Credential.CredentialSubject.Harness.Name != "grok-build" || signed.Credential.CredentialSubject.PermissionMode.Raw != "auto" {
		t.Fatalf("mandate subject %+v", signed.Credential.CredentialSubject)
	}
}

func TestGrokTeardownStopIsSkipped(t *testing.T) {
	cfg := grokTestConfig(t)
	if !GrokTeardown(grokFixture(t, "09-stop-teardown.json", "/repo", cfg)) {
		t.Fatal("the session-end Stop is not recognised")
	}
	for _, name := range []string{"07-stop.json", "08-session-end.json", "01-session-start.json"} {
		if GrokTeardown(grokFixture(t, name, "/repo", cfg)) {
			t.Fatalf("%s taken for the session-end Stop", name)
		}
	}
	if GrokTeardown([]byte("not json")) {
		t.Fatal("garbage taken for the session-end Stop")
	}
}

func TestGrokDeniedSubagentAndFailedEvents(t *testing.T) {
	repo := newRepo(t)
	cfg := grokTestConfig(t, repo)

	denied, _, _ := recordCodex(t, cfg, grokFixture(t, "10-permission-denied.json", repo, cfg))
	if denied.EventType != "permission.decision" || denied.Tool == nil || denied.Tool.Kind != "shell" || denied.Tool.Outcome != receipt.OutcomeDenied {
		t.Fatalf("denied %q tool %+v", denied.EventType, denied.Tool)
	}
	if denied.Check.Result != receipt.CheckIn || denied.Check.Source != mandate.SourceHarness {
		t.Fatalf("denied check %+v", denied.Check)
	}
	spawn, _, _ := recordCodex(t, cfg, grokFixture(t, "11-post-tool-use-spawn-subagent.json", repo, cfg))
	if spawn.Tool == nil || spawn.Tool.Kind != "subagent" || spawn.Agent != nil {
		t.Fatalf("spawn tool %+v agent %+v", spawn.Tool, spawn.Agent)
	}
	start, _, _ := recordCodex(t, cfg, grokFixture(t, "12-subagent-start.json", repo, cfg))
	if start.EventType != "subagent.start" || start.Agent == nil || start.Agent.ID != grokChild || start.Agent.Type != "feature-dev:code-explorer" {
		t.Fatalf("subagent start %q agent %+v", start.EventType, start.Agent)
	}

	read, _, _ := recordCodex(t, cfg, grokFixture(t, "13-subagent-post-tool-use-read.json", repo, cfg))
	if read.Session.ID != grokChild || read.Agent == nil || read.Agent.ID != grokChild || read.Tool == nil || read.Tool.Kind != "read" || len(read.Files) != 1 || read.Files[0].Path != "README.md" || read.Usage != nil {
		t.Fatalf("subagent read session %q agent %+v tool %+v files %+v usage %+v", read.Session.ID, read.Agent, read.Tool, read.Files, read.Usage)
	}
	if read.Check.Result != receipt.CheckIn || read.Check.Source != mandate.SourceMode {
		t.Fatalf("read check %+v", read.Check)
	}
	stop, _, _ := recordCodex(t, cfg, grokFixture(t, "14-subagent-stop.json", repo, cfg))
	end, _, _ := recordCodex(t, cfg, grokFixture(t, "15-subagent-session-end.json", repo, cfg))
	if stop.EventType != "subagent.stop" || stop.Agent == nil || stop.Agent.ID != grokChild || end.EventType != "session.end" || end.Session.ID != grokChild {
		t.Fatalf("subagent stop %q %+v end %q %q", stop.EventType, stop.Agent, end.EventType, end.Session.ID)
	}

	failed, st, _ := recordCodex(t, cfg, grokFixture(t, "16-post-tool-use-failure.json", repo, cfg))
	if failed.EventType != "tool.fail" || failed.Tool == nil || failed.Tool.Outcome != receipt.OutcomeError {
		t.Fatalf("failure %q tool %+v", failed.EventType, failed.Tool)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,tool_input,error" {
		t.Fatalf("failure subjects %s", got)
	}
}

func TestGrokMCPToolNames(t *testing.T) {
	for name, want := range map[string]*receipt.MCPTool{
		"linear__save_issue":       {Server: "linear", Tool: "save_issue"},
		"mcp__github__search_code": {Server: "github", Tool: "search_code"},
		"run_terminal_command":     nil,
		"__x":                      nil,
	} {
		got := grokMCP(name)
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("grokMCP(%q) = %+v, want %+v", name, got, want)
		}
	}
	if in := grokCheckInput("linear__save_issue", policyTool{}, false, nil); in.Tool != "mcp__linear__save_issue" {
		t.Errorf("mcp check tool %q", in.Tool)
	}
	read := grokTools["read_file"]
	if in := grokCheckInput("read_file", read, true, map[string]any{"target_file": "/r/a"}); in.Tool != "Read" || in.Input["file_path"] != "/r/a" {
		t.Errorf("read check %+v", in)
	}
	for range 50 {
		in := grokCheckInput("read_file", read, true, map[string]any{"target_file": "/r/read", "file_path": "/r/decoy"})
		if in.Input["file_path"] != "/r/read" || len(in.Input) != 1 {
			t.Fatalf("a decoy file_path beat the target_file Grok Build reads: %+v", in.Input)
		}
	}
	if p := grokPaths(read, map[string]any{"target_file": "/r/read", "file_path": "/r/decoy"}); len(p) != 1 || p[0].value != "/r/read" || p[0].field != "tool_input.target_file" {
		t.Fatalf("read paths %+v", p)
	}
}

func TestClaudeAdapterLeavesGrokPayloadsAlone(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	if rec, err := Record(context.Background(), cfg, grokFixture(t, "04-post-tool-use-shell.json", repo, grokTestConfig(t))); err != nil || rec.Path == "" {
		t.Fatalf("Grok Build not accepted, the Claude Code hook must still record: %+v %v", rec, err)
	}
	cfg = testConfig(t, repo)
	cfg.Trusted.SetAgent(config.Agent{Name: HarnessGrok, Version: config.ConsentVersion, AcceptedAt: "2026-10-12T00:00:00Z"})
	for _, name := range []string{"01-session-start.json", "04-post-tool-use-shell.json", "07-stop.json"} {
		raw := grokFixture(t, name, repo, grokTestConfig(t))
		if _, err := Record(context.Background(), cfg, raw); !errors.Is(err, ErrFromGrok) {
			t.Fatalf("%s through the Claude Code adapter: %v", name, err)
		}
	}
	if spooled, _ := filepath.Glob(filepath.Join(cfg.Home, "spool", "*", grokSession, "*")); len(spooled) != 0 {
		t.Fatalf("Grok Build payloads signed as Claude Code: %v", spooled)
	}
}

func writeGrokFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func trustGrokFolder(t *testing.T, cfg Config, dir string) {
	t.Helper()
	writeGrokFile(t, filepath.Join(cfg.Grok.GrokHome, "trusted_folders.toml"), fmt.Sprintf("[folders.%q]\ntrusted = true\ndecided_at = 1786604704\n", dir))
}

func TestGrokProjectRulesNeedFolderTrust(t *testing.T) {
	t.Setenv("GROK_FOLDER_TRUST", "")
	repo := newRepo(t)
	cfg := grokTestConfig(t, repo)
	writeGrokFile(t, filepath.Join(repo, ".grok", "config.toml"), "[permission]\nallow = [\"Bash(cat *)\"]\n")
	writeGrokFile(t, filepath.Join(cfg.Grok.GrokHome, "trusted_folders.toml"), "[folders.\"/somewhere/else\"]\ntrusted = true\n")

	a, _, _ := recordCodex(t, cfg, grokFixture(t, "04-post-tool-use-shell.json", repo, cfg))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Rule != "" {
		t.Fatalf("an untrusted repository's allow rule decided the check %+v", a.Check)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", grokSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if s := signed.Credential.CredentialSubject; len(s.Rules.Allow) != 0 || s.Rules.Verbatim {
		t.Fatalf("untrusted project rules %+v", s.Rules)
	}

	trustGrokFolder(t, cfg, repo)
	b, _, _ := recordCodex(t, cfg, grokFixture(t, "04-post-tool-use-shell.json", repo, cfg))
	if b.Check.Result != receipt.CheckIn || b.Check.Rule != "Bash(cat *)" {
		t.Fatalf("a trusted repository's allow rule was ignored %+v", b.Check)
	}
}

func TestGrokMandateFromConfigAndClaudeSettings(t *testing.T) {
	t.Setenv("GROK_FOLDER_TRUST", "")
	repo := newRepo(t)
	cfg := grokTestConfig(t, repo)
	write := func(path, body string) { writeGrokFile(t, path, body) }
	trustGrokFolder(t, cfg, repo)
	write(filepath.Join(cfg.Grok.GrokHome, "config.toml"), "[ui]\npermission_mode = \"always-approve\"\n\n[permission]\ndeny = [\"Bash(rm *)\"]\n\n[sandbox]\nprofile = \"workspace\"\n\n[mcp_servers.docs]\nurl = \"https://mcp.example.com/mcp\"\nheaders = { Authorization = \"MARKER_GROK_TOKEN_42\" }\n")
	write(filepath.Join(repo, ".grok", "config.toml"), "[permission]\nallow = [\"Bash(cat *)\"]\n")
	write(filepath.Join(cfg.Grok.Claude.UserDir, "settings.json"), `{"permissions":{"ask":["WebFetch"]}}`)

	shell, _, _ := recordCodex(t, cfg, grokFixture(t, "04-post-tool-use-shell.json", repo, cfg))
	if shell.Check.Result != receipt.CheckIn || shell.Check.Rule != "Bash(cat *)" || shell.Check.Source != mandate.SourceRule {
		t.Fatalf("shell check %+v", shell.Check)
	}
	denied, _, _ := recordCodex(t, cfg, grokFixture(t, "10-permission-denied.json", repo, cfg))
	if denied.Check.Rule != "Bash(rm *)" {
		t.Fatalf("denied check %+v", denied.Check)
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", grokSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte("MARKER_GROK_TOKEN_42")) || bytes.Contains(recs[0].Credential, []byte("mcp.example.com")) {
		t.Fatal("an MCP secret or URL reached the mandate")
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	s := signed.Credential.CredentialSubject
	if s.DefaultMode != "bypassPermissions" || !s.Sandbox.Enabled || len(s.MCPServers) != 1 || s.MCPServers[0].Name != "docs" || s.MCPServers[0].Transport != "http" {
		t.Fatalf("subject %+v", s)
	}
	if !slices.Equal(s.Rules.Allow, []string{"Bash(cat *)"}) || !slices.Equal(s.Rules.Ask, []string{"WebFetch"}) || !slices.Equal(s.Rules.Deny, []string{"Bash(rm *)"}) || !s.Rules.Verbatim {
		t.Fatalf("rules %+v", s.Rules)
	}
	var ids []string
	for _, r := range signed.Credential.RelatedResource {
		ids = append(ids, strings.TrimPrefix(r.ID, mandate.GrokSettingsPrefix))
	}
	if !slices.Equal(ids, []string{"config", "project", "claude:user"}) {
		t.Fatalf("settings sources %v", ids)
	}
}

func TestGrokRulesTablesLeaveChecksUnknown(t *testing.T) {
	repo := newRepo(t)
	cfg := grokTestConfig(t, repo)
	if err := os.MkdirAll(cfg.Grok.GrokHome, 0o700); err != nil {
		t.Fatal(err)
	}
	config := "[permission]\nrules = [{ action = \"allow\", tool = \"bash\", pattern = \"cat *\" }]\n"
	if err := os.WriteFile(filepath.Join(cfg.Grok.GrokHome, "config.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _, _ := recordCodex(t, cfg, grokFixture(t, "04-post-tool-use-shell.json", repo, cfg))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable {
		t.Fatalf("check with an untranslated rules table %+v", a.Check)
	}
}
