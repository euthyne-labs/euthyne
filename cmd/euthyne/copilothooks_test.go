package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const copilotTestSession = "4f8c2a1e-6b3d-4e9a-9c7f-2d5e8a1b3c4d"

var copilotFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "copilot"))

func copilotPayload(t *testing.T, name, repo, copilotHome string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(copilotFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("${REPO}", repo, "${COPILOT_HOME}", copilotHome).Replace(string(raw))
}

type copilotHooksFile struct {
	Version int                         `json:"version"`
	Hooks   map[string][]map[string]any `json:"hooks"`
}

func readCopilotHooks(t *testing.T, path string) copilotHooksFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f copilotHooksFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return f
}

func copilotMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	copilotHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COPILOT_HOME", copilotHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), copilotHome
}

func TestInitInstallsCopilotHooksInTheRepository(t *testing.T) {
	copilotHome := t.TempDir()
	t.Setenv("COPILOT_HOME", copilotHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)

	res := euthyne(t, "", append([]string{"init", "--json", "--yes", "--accept-recording", "--no-otel", "--agent", "copilot", "--server", srv.url, "--token", token}, global...)...)
	if res.code != 0 {
		t.Fatalf("init --agent copilot: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "GitHub Copilot CLI: Euthyne also records") || !strings.Contains(res.stderr, "trust the folder") {
		t.Fatalf("init output lacks the Copilot CLI terms or trust step:\n%s", res.stderr)
	}
	var out initJSON
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("init --json %q: %v", res.stdout, err)
	}
	hooksFile := filepath.Join(repo, ".github", "hooks", "euthyne.json")
	if len(out.Agents) != 1 || out.Agents[0] != (agentInitJSON{Name: "copilot", Hooks: "installed", HookSettings: hooksFile, Scope: hooksRepo}) {
		t.Fatalf("init agents %+v", out.Agents)
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "settings.local.json")); !os.IsNotExist(err) {
		t.Fatalf("Claude Code hooks installed with --agent copilot: %v", err)
	}
	f := readCopilotHooks(t, hooksFile)
	if f.Version != 1 || len(f.Hooks) != len(copilotAgent.events) {
		t.Fatalf("hooks file %+v", f)
	}
	for _, event := range copilotAgent.events {
		entries := f.Hooks[event]
		if len(entries) != 1 || entries[0]["type"] != "command" || entries[0]["command"] != "euthyne hook copilot "+event || entries[0]["hooks"] != nil || entries[0]["matcher"] != nil {
			t.Fatalf("%s entries %+v, want one flat command entry naming the event", event, entries)
		}
	}
	exclude, err := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude"))
	if err != nil || !strings.Contains(string(exclude), ".github/hooks/euthyne.json") {
		t.Fatalf("hooks file not git-ignored: %s %v", exclude, err)
	}

	again := euthyne(t, "", append([]string{"init", "--agent", "copilot"}, global...)...)
	if again.code != 0 || !strings.Contains(again.stdout, "GitHub Copilot CLI hooks already in") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if f := readCopilotHooks(t, hooksFile); len(f.Hooks["agentStop"]) != 1 {
		t.Fatalf("second init duplicated hooks: %+v", f.Hooks)
	}

	steps := [][2]string{{"01-session-start.json", "sessionStart"}, {"03-post-tool-use-bash.json", "postToolUse"}, {"10-agent-stop.json", "agentStop"}}
	for _, s := range steps {
		res := euthyne(t, copilotPayload(t, s[0], repo, copilotHome), append([]string{"hook", "copilot", s[1]}, global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook copilot %s: exit %d %q %q", s[0], res.code, res.stdout, res.stderr)
		}
	}
	pending, err := filepath.Glob(filepath.Join(home, "spool", "*", copilotTestSession, "0*.json"))
	if err != nil || len(pending) != 3 {
		t.Fatalf("copilot receipts %v %v", pending, err)
	}
	if h := readHookErrors(home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	st := euthyne(t, "", append([]string{"status"}, global...)...)
	if !strings.Contains(st.stdout, "GitHub Copilot CLI: recording") {
		t.Fatalf("status after Copilot CLI events:\n%s", st.stdout)
	}

	un := euthyne(t, "", append([]string{"uninstall", "--agent", "copilot", "--yes"}, global...)...)
	if un.code != 0 {
		t.Fatalf("uninstall --agent copilot: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(hooksFile); !os.IsNotExist(err) {
		t.Fatalf("the hooks file init created is still there: %v", err)
	}
	if exclude, _ := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude")); strings.Contains(string(exclude), ".github/hooks/euthyne.json") {
		t.Fatal("exclude line left after uninstall")
	}
	after, err := config.Load(home)
	if _, still := after.Agent("copilot"); err != nil || still || !after.Consented() {
		t.Fatalf("config after uninstall --agent copilot %+v %v", after, err)
	}
	res = euthyne(t, copilotPayload(t, "02-user-prompt-submitted.json", repo, copilotHome), append([]string{"hook", "copilot", "userPromptSubmitted"}, global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook copilot after uninstall: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if again, _ := filepath.Glob(filepath.Join(home, "spool", "*", copilotTestSession, "0*.json")); len(again) != 3 {
		t.Fatalf("recorded Copilot CLI after it was uninstalled: %v", again)
	}
}

func TestCopilotUserHooksFileInitCreatedGoesAway(t *testing.T) {
	m, copilotHome := copilotMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "copilot", "--hooks", "user"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	hooksFile := filepath.Join(copilotHome, "hooks", "euthyne.json")
	if f := readCopilotHooks(t, hooksFile); f.Version != 1 || len(f.Hooks) != len(copilotAgent.events) {
		t.Fatalf("user hooks file %+v", f)
	}
	if info, err := os.Stat(hooksFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("user hooks file mode %v %v", info, err)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "copilot", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(hooksFile); !os.IsNotExist(err) {
		t.Fatalf("the hooks file init created is still there: %v", err)
	}
	if info, err := os.Stat(copilotHome); err != nil || !info.IsDir() {
		t.Fatalf("COPILOT_HOME, which existed before init, was removed: %v", err)
	}
}

func TestCopilotHookNeedsItsOwnAcceptance(t *testing.T) {
	m, copilotHome := copilotMachine(t)
	res := euthyne(t, copilotPayload(t, "01-session-start.json", m.repo, copilotHome), append([]string{"hook", "copilot", "sessionStart"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook copilot: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", copilotTestSession, "0*.json")); len(spooled) != 0 {
		t.Fatalf("recorded Copilot CLI on a device that only accepted Claude Code: %v", spooled)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".github", "hooks")); !os.IsNotExist(err) {
		t.Fatal("init without --agent copilot touched .github/hooks")
	}
}

func TestCopilotHookNeedsTheEventName(t *testing.T) {
	m, copilotHome := copilotMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "copilot"}, m.global...)...); res.code != 0 {
		t.Fatalf("init --agent copilot: %d %s%s", res.code, res.stdout, res.stderr)
	}
	res := euthyne(t, copilotPayload(t, "01-session-start.json", m.repo, copilotHome), append([]string{"hook", "copilot"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook copilot without an event disrupted the agent: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if h := readHookErrors(m.home); h.Errors != 1 || !strings.Contains(h.LastError, "event name") {
		t.Fatalf("hook errors %+v", h)
	}
}

func TestCopilotRefusesATrackedRepositoryHooksFile(t *testing.T) {
	m, _ := copilotMachine(t)
	shared := filepath.Join(m.repo, ".github", "hooks", "euthyne.json")
	if err := os.MkdirAll(filepath.Dir(shared), 0o755); err != nil {
		t.Fatal(err)
	}
	team := "{\n  \"version\": 1,\n  \"hooks\": {}\n}\n"
	if err := os.WriteFile(shared, []byte(team), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, m.repo, "add", ".github/hooks/euthyne.json")
	gitRun(t, m.repo, "commit", "-q", "-m", "team hooks")
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "copilot"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "--hooks user") {
		t.Fatalf("init into a tracked hooks file: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(shared); string(b) != team {
		t.Fatalf("the shared hooks file changed:\n%s", b)
	}
}

func TestCopilotRemovingEveryHookEmptiesTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "euthyne.json")
	if _, err := copilotAgent.installHooks(path, copilotAgent.defaultCommand()); err != nil {
		t.Fatal(err)
	}
	if removed, err := copilotAgent.removeHooks(path); err != nil || !removed {
		t.Fatalf("removeHooks = %v %v", removed, err)
	}
	o, err := readObject(path)
	if err != nil || len(o) != 0 {
		t.Fatalf("a file Euthyne filled alone is not left empty: %v %v", o, err)
	}
}

func TestCopilotEventsInClaudeHooksAreNotRecordedAsClaudeCode(t *testing.T) {
	m, copilotHome := copilotMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "claude-code", "--agent", "copilot"}, m.global...)...); res.code != 0 {
		t.Fatalf("init --agent copilot: %d %s%s", res.code, res.stdout, res.stderr)
	}
	for _, name := range []string{"session-start.json", "post-tool-use.json", "stop.json"} {
		raw := copilotPayload(t, filepath.Join("claude-settings", name), m.repo, copilotHome)
		res := euthyne(t, raw, append([]string{"hook", "claude-code"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook claude-code %s: %d %q %q", name, res.code, res.stdout, res.stderr)
		}
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", copilotTestSession, "0*.json")); len(spooled) != 0 {
		t.Fatalf("Copilot CLI events signed as Claude Code: %v", spooled)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if log, _ := os.ReadFile(filepath.Join(m.home, hookLogName)); strings.Count(string(log), "skipped: a Claude Code hook ran inside Copilot CLI") != 3 {
		t.Fatalf("skips not logged:\n%s", log)
	}

	claude := `{"session_id":"claude-1","cwd":"` + m.repo + `","hook_event_name":"Stop","transcript_path":"/tmp/t.jsonl","permission_mode":"default"}`
	if res := euthyne(t, claude, append([]string{"hook", "claude-code"}, m.global...)...); res.code != 0 {
		t.Fatalf("hook claude-code: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", "claude-1", "0*.json")); len(spooled) != 1 {
		t.Fatalf("a Claude Code event was dropped: %v", spooled)
	}
}
