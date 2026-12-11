package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const grokTestSession = "01a15381-b3d8-7420-a56e-7ef991a9cbcc"

var grokFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "grok"))

func grokPayload(t *testing.T, name, repo, grokHome string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(grokFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("${REPO}", repo, "${GROK_HOME}", grokHome).Replace(string(raw))
}

func grokMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	grokHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GROK_HOME", grokHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), grokHome
}

func grokHooksIn(t *testing.T, path string) map[string]int {
	t.Helper()
	settings, err := readObject(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := settings.get("hooks")
	hooks, err := parseObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, m := range hooks {
		groups, err := arrayValues(m.value)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range groups {
			if grokAgent.hasHook([]jsontext.Value{g}) {
				counts[m.key]++
			}
		}
	}
	return counts
}

func grokSpooled(t *testing.T, home string) []string {
	t.Helper()
	spooled, err := filepath.Glob(filepath.Join(home, "spool", "*", grokTestSession, "0*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return spooled
}

func TestInitInstallsGrokUserHooksAndRecords(t *testing.T) {
	m, grokHome := grokMachine(t)
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "grok-build", "--hooks", "user"}, m.global...)...)
	if res.code != 0 {
		t.Fatalf("init --agent grok-build: %d %s%s", res.code, res.stdout, res.stderr)
	}
	out := res.stdout + res.stderr
	if !strings.Contains(out, "Grok Build: Euthyne also records") || !strings.Contains(out, "Grok Build mandate preview") || strings.Contains(out, "/hooks-trust") {
		t.Fatalf("init output lacks the Grok Build terms or preview, or asks for trust a user hook does not need:\n%s", out)
	}
	hooksFile := filepath.Join(grokHome, "hooks", "euthyne.json")
	counts := grokHooksIn(t, hooksFile)
	for _, event := range grokAgent.events {
		if counts[event] != 1 {
			t.Fatalf("hooks for %s: %d, want 1 (%v)", event, counts[event], counts)
		}
	}
	raw, _ := os.ReadFile(hooksFile)
	if !strings.Contains(string(raw), `"timeout": 30`) || strings.Contains(string(raw), "matcher") || !strings.Contains(string(raw), "hook grok-build") {
		t.Fatalf("hooks file:\n%s", raw)
	}
	if again := euthyne(t, "", append([]string{"init", "--agent", "grok-build", "--hooks", "user"}, m.global...)...); again.code != 0 || !strings.Contains(again.stdout, "Grok Build hooks already in") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if counts := grokHooksIn(t, hooksFile); counts["Stop"] != 1 {
		t.Fatalf("second init duplicated hooks: %v", counts)
	}

	for _, name := range []string{"01-session-start.json", "04-post-tool-use-shell.json", "07-stop.json", "08-session-end.json", "09-stop-teardown.json"} {
		res := euthyne(t, grokPayload(t, name, m.repo, grokHome), append([]string{"hook", "grok-build"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook grok-build %s: exit %d %q %q", name, res.code, res.stdout, res.stderr)
		}
	}
	if spooled := grokSpooled(t, m.home); len(spooled) != 4 {
		t.Fatalf("grok receipts %v, want four with the session-end Stop skipped", spooled)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if st := euthyne(t, "", append([]string{"status"}, m.global...)...); !strings.Contains(st.stdout, "Grok Build: recording") {
		t.Fatalf("status after Grok Build events:\n%s", st.stdout)
	}

	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "grok-build", "--yes"}, m.global...)...); un.code != 0 {
		t.Fatalf("uninstall --agent grok-build: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(hooksFile); !os.IsNotExist(err) {
		t.Fatalf("the hooks file init created is still there: %v", err)
	}
	if info, err := os.Stat(grokHome); err != nil || !info.IsDir() {
		t.Fatalf("GROK_HOME, which existed before init, was removed: %v", err)
	}
	after, err := config.Load(m.home)
	if _, still := after.Agent("grok-build"); err != nil || still {
		t.Fatalf("config after uninstall --agent grok-build %+v %v", after, err)
	}
	euthyne(t, grokPayload(t, "02-user-prompt-submit.json", m.repo, grokHome), append([]string{"hook", "grok-build"}, m.global...)...)
	if spooled := grokSpooled(t, m.home); len(spooled) != 4 {
		t.Fatalf("recorded Grok Build after it was uninstalled: %v", spooled)
	}
}

func TestGrokUserHooksKeepOtherToolsHooks(t *testing.T) {
	m, grokHome := grokMachine(t)
	hooksFile := filepath.Join(grokHome, "hooks", "euthyne.json")
	if err := os.MkdirAll(filepath.Dir(hooksFile), 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"notify-send done"}]}]}}`
	if err := os.WriteFile(hooksFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(grokHome, "hooks", "other.json")
	if err := os.WriteFile(other, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "grok-build", "--hooks", "user"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "grok-build", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	for _, path := range []string{hooksFile, other} {
		if b, _ := os.ReadFile(path); string(b) != original {
			t.Fatalf("%s after uninstall:\n%s\nwant:\n%s", path, b, original)
		}
	}
}

func TestGrokRepoHooksAreGitIgnoredAndNeedTrust(t *testing.T) {
	m, _ := grokMachine(t)
	res := euthyne(t, "", append([]string{"init", "--json", "--yes", "--accept-recording", "--agent", "grok-build"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stderr, "/hooks-trust") {
		t.Fatalf("init --agent grok-build: %d %s%s", res.code, res.stdout, res.stderr)
	}
	hooksFile := filepath.Join(m.repo, ".grok", "hooks", "euthyne.json")
	var out initJSON
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("init --json %q: %v", res.stdout, err)
	}
	if !slices.Contains(out.Agents, agentInitJSON{Name: "grok-build", Hooks: "installed", HookSettings: hooksFile, Scope: hooksRepo}) {
		t.Fatalf("init agents %+v", out.Agents)
	}
	if exclude, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude")); !strings.Contains(string(exclude), ".grok/hooks/euthyne.json") {
		t.Fatalf("hooks file not git-ignored:\n%s", exclude)
	}
	st := euthyne(t, "", append([]string{"status", "--json"}, m.global...)...)
	var status statusJSON
	if err := json.Unmarshal([]byte(st.stdout), &status); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(status.Agents, func(a agentStatus) bool { return a.Name == "grok-build" && a.State == agentWaitingTrust }) {
		t.Fatalf("status agents before the first Grok Build event %+v", status.Agents)
	}
	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "grok-build", "--yes"}, m.global...)...); un.code != 0 {
		t.Fatalf("uninstall: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(hooksFile); !os.IsNotExist(err) {
		t.Fatalf("the hooks file init created is still there: %v", err)
	}
	if exclude, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude")); strings.Contains(string(exclude), ".grok/hooks/euthyne.json") {
		t.Fatal("exclude line left after uninstall")
	}
}

func TestClaudeHookLeavesGrokEventsToTheGrokAdapter(t *testing.T) {
	m, grokHome := grokMachine(t)
	if init := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "grok-build", "--hooks", "user"}, m.global...)...); init.code != 0 {
		t.Fatalf("init --agent grok-build: %d %s%s", init.code, init.stdout, init.stderr)
	}
	payload := grokPayload(t, "04-post-tool-use-shell.json", m.repo, grokHome)
	if res := euthyne(t, payload, append([]string{"hook", "claude-code"}, m.global...)...); res.code != 0 || res.stderr != "" {
		t.Fatalf("hook claude-code: %d %q", res.code, res.stderr)
	}
	if spooled := grokSpooled(t, m.home); len(spooled) != 0 {
		t.Fatalf("a Grok Build event run through the Claude Code settings was signed as Claude Code: %v", spooled)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if log, _ := os.ReadFile(filepath.Join(m.home, hookLogName)); !strings.Contains(string(log), "skipped: a Claude Code hook ran inside Grok Build") {
		t.Fatalf("the skip left no line in hook.log:\n%s", log)
	}

	t.Setenv("GROK_HOOK_EVENT", "post_tool_use")
	m.hook(t, "claude-env-only", "SessionStart")
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", "claude-env-only", "0*.json")); len(spooled) != 1 {
		t.Fatalf("a Claude Code payload was skipped on an inherited GROK_HOOK_EVENT: %v", spooled)
	}
}

func TestGrokAndOtherHooksStayApart(t *testing.T) {
	for _, command := range []string{"euthyne hook grok-build", "'/Users/Jo Doe/bin/euthyne' hook grok-build"} {
		if !grokAgent.isHook(command) || isEuthyneHook(command) || codexAgent.isHook(command) {
			t.Errorf("%q: grok %v claude %v codex %v", command, grokAgent.isHook(command), isEuthyneHook(command), codexAgent.isHook(command))
		}
	}
	if grokAgent.isHook("euthyne hook codex") || grokAgent.isHook(hookCommand) {
		t.Error("the Grok Build spec claims another agent's hook")
	}
}
