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

const geminiTestSession = "87a4c39d-8f6d-48b0-89c1-3257f3759988"

var geminiFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "gemini"))

func geminiPayload(t *testing.T, name, repo, geminiHome string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(geminiFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("${REPO}", repo, "${GEMINI_DIR}", filepath.Join(geminiHome, ".gemini")).Replace(string(raw))
}

func geminiHooksIn(t *testing.T, path string) map[string]int {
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
			if geminiAgent.hasHook([]jsontext.Value{g}) {
				counts[m.key]++
			}
		}
	}
	return counts
}

func geminiMachine(t *testing.T) string {
	t.Helper()
	geminiHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GEMINI_CLI_HOME", geminiHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return geminiHome
}

func TestInitInstallsGeminiHooksInTheRepository(t *testing.T) {
	geminiHome := geminiMachine(t)
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)

	res := euthyne(t, "", append([]string{"init", "--json", "--yes", "--accept-recording", "--no-otel", "--agent", "gemini-cli", "--server", srv.url, "--token", token}, global...)...)
	if res.code != 0 {
		t.Fatalf("init --agent gemini-cli: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "Gemini CLI: Euthyne also records") || !strings.Contains(res.stderr, "Gemini CLI mandate preview") {
		t.Fatalf("init output lacks the Gemini CLI terms or preview:\n%s", res.stderr)
	}
	var out initJSON
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("init --json %q: %v", res.stdout, err)
	}
	settingsFile := filepath.Join(repo, ".gemini", "settings.json")
	if len(out.Agents) != 1 || out.Agents[0] != (agentInitJSON{Name: "gemini-cli", Hooks: "installed", HookSettings: settingsFile, Scope: hooksRepo}) {
		t.Fatalf("init agents %+v", out.Agents)
	}
	counts := geminiHooksIn(t, settingsFile)
	for _, event := range geminiAgent.events {
		if counts[event] != 1 {
			t.Fatalf("hooks for %s: %d, want 1 (%v)", event, counts[event], counts)
		}
	}
	raw, _ := os.ReadFile(settingsFile)
	if strings.Count(string(raw), `"matcher": "*"`) != 2 || strings.Contains(string(raw), "timeout") {
		t.Fatalf("settings file:\n%s", raw)
	}
	exclude, err := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude"))
	if err != nil || !strings.Contains(string(exclude), ".gemini/settings.json") {
		t.Fatalf("settings file not git-ignored: %s %v", exclude, err)
	}

	again := euthyne(t, "", append([]string{"init", "--agent", "gemini-cli"}, global...)...)
	if again.code != 0 || !strings.Contains(again.stdout, "Gemini CLI hooks already in") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if counts := geminiHooksIn(t, settingsFile); counts["AfterTool"] != 1 {
		t.Fatalf("second init duplicated hooks: %v", counts)
	}

	for _, name := range []string{"01-session-start.json", "03-after-tool-run-shell-command.json", "05-after-agent.json"} {
		res := euthyne(t, geminiPayload(t, name, repo, geminiHome), append([]string{"hook", "gemini-cli"}, global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook gemini-cli %s: exit %d %q %q", name, res.code, res.stdout, res.stderr)
		}
	}
	if pending, err := filepath.Glob(filepath.Join(home, "spool", "*", geminiTestSession, "0*.json")); err != nil || len(pending) != 3 {
		t.Fatalf("gemini receipts %v %v", pending, err)
	}
	if h := readHookErrors(home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if st := euthyne(t, "", append([]string{"status"}, global...)...); !strings.Contains(st.stdout, "Gemini CLI: recording") {
		t.Fatalf("status after Gemini CLI events:\n%s", st.stdout)
	}

	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "gemini-cli", "--yes"}, global...)...); un.code != 0 {
		t.Fatalf("uninstall --agent gemini-cli: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(filepath.Join(repo, ".gemini")); !os.IsNotExist(err) {
		t.Fatalf("the .gemini directory init created is still there: %v", err)
	}
	after, err := config.Load(home)
	if _, still := after.Agent("gemini-cli"); err != nil || still || !after.Consented() {
		t.Fatalf("config after uninstall --agent gemini-cli %+v %v", after, err)
	}
	res = euthyne(t, geminiPayload(t, "02-before-agent.json", repo, geminiHome), append([]string{"hook", "gemini-cli"}, global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook gemini-cli after uninstall: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if again, _ := filepath.Glob(filepath.Join(home, "spool", "*", geminiTestSession, "0*.json")); len(again) != 3 {
		t.Fatalf("recorded Gemini CLI after it was uninstalled: %v", again)
	}
}

func TestGeminiUserSettingsRoundTripByteForByte(t *testing.T) {
	geminiHome := geminiMachine(t)
	settingsFile := filepath.Join(geminiHome, ".gemini", "settings.json")
	original := "{\n  \"model\": {\n    \"name\": \"gemini-2.5-pro\"\n  },\n  \"hooks\": {\n    \"AfterAgent\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"notify-send done\"\n          }\n        ]\n      }\n    ]\n  }\n}\n"
	if err := os.MkdirAll(filepath.Dir(settingsFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	m := enrolledMachine(t, startFakeServer(t))
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "gemini-cli", "--hooks", "user"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Gemini CLI hooks installed in "+settingsFile) {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	settings, err := readObject(settingsFile)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := settings.get("hooks")
	hooks, _ := parseObject(raw)
	afterAgent, _ := hooks.get("AfterAgent")
	groups, _ := arrayValues(afterAgent)
	if len(groups) != 2 || !strings.Contains(string(groups[0]), "notify-send done") || !geminiAgent.hasHook(groups[1:]) {
		t.Fatalf("AfterAgent groups %s", afterAgent)
	}
	if model, _ := settings.get("model"); !strings.Contains(string(model), "gemini-2.5-pro") {
		t.Fatalf("model setting %s", model)
	}
	cfg, err := config.Load(m.home)
	if err != nil {
		t.Fatal(err)
	}
	gemini, _ := cfg.Agent("gemini-cli")
	if gemini.UserHooks == nil || gemini.UserHooks.Settings != settingsFile || len(gemini.UserHooks.Backups) != 1 || !strings.Contains(filepath.Base(gemini.UserHooks.Backups[0]), "gemini-settings-") {
		t.Fatalf("gemini user hooks %+v", gemini.UserHooks)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "gemini-cli", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(settingsFile); string(b) != original {
		t.Fatalf("settings after uninstall:\n%s\nwant:\n%s", b, original)
	}
}

func TestGeminiHookNeedsItsOwnAcceptanceAndNeverDisruptsTheAgent(t *testing.T) {
	geminiHome := geminiMachine(t)
	t.Setenv("CLAUDE_PROJECT_DIR", "/definitely/not/the/repo")
	m := enrolledMachine(t, startFakeServer(t))
	res := euthyne(t, geminiPayload(t, "01-session-start.json", m.repo, geminiHome), append([]string{"hook", "gemini-cli"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook gemini-cli: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", geminiTestSession, "0*.json")); len(spooled) != 0 {
		t.Fatalf("recorded Gemini CLI on a device that only accepted Claude Code: %v", spooled)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".gemini")); !os.IsNotExist(err) {
		t.Fatal("init without --agent gemini-cli touched .gemini")
	}

	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "gemini-cli"}, m.global...)...); res.code != 0 {
		t.Fatalf("init --agent gemini-cli: %d %s%s", res.code, res.stdout, res.stderr)
	}
	for _, stdin := range []string{"not json", `{"session_id":"s-bad","hook_event_name":"AfterTool","cwd":"` + m.repo + `","tool_name":"run shell"}`, geminiPayload(t, "04-after-tool-write-file.json", m.repo, geminiHome)} {
		res := euthyne(t, stdin, append([]string{"hook", "gemini-cli"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook gemini-cli disrupted the agent: exit %d %q %q", res.code, res.stdout, res.stderr)
		}
	}
	h := readHookErrors(m.home)
	if h.Errors != 0 || h.Malformed != 2 {
		t.Fatalf("hook counters %+v", h)
	}
	if signed, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", geminiTestSession, "0*.json")); len(signed) != 1 {
		t.Fatalf("the write_file receipt was not signed: %v", signed)
	}
}

func TestGeminiAndClaudeHooksStayApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if _, err := geminiAgent.installHooks(path, "/home/dev/.local/bin/euthyne hook gemini-cli"); err != nil {
		t.Fatal(err)
	}
	if _, err := installHooks(path, hookCommand); err != nil {
		t.Fatal(err)
	}
	if changed, err := geminiAgent.installHooks(path, geminiAgent.defaultCommand()); err != nil || changed {
		t.Fatalf("a second Gemini CLI install added hooks again: %v %v", changed, err)
	}
	if removed, err := removeHooks(path); err != nil || !removed {
		t.Fatalf("removeHooks = %v %v", removed, err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "hook claude-code") || strings.Count(string(b), "hook gemini-cli") != len(geminiAgent.events) {
		t.Fatalf("removing the Claude Code hooks touched the Gemini CLI ones:\n%s", b)
	}
	if removed, err := geminiAgent.removeHooks(path); err != nil || !removed {
		t.Fatalf("gemini removeHooks = %v %v", removed, err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "euthyne") {
		t.Fatalf("hooks left:\n%s", b)
	}
	for _, command := range []string{"euthyne hook gemini-cli", "'/Users/Jo Doe/bin/euthyne' hook gemini-cli"} {
		if !geminiAgent.isHook(command) || isEuthyneHook(command) || codexAgent.isHook(command) {
			t.Errorf("%q: gemini %v claude %v codex %v", command, geminiAgent.isHook(command), isEuthyneHook(command), codexAgent.isHook(command))
		}
	}
	missing := func(string) (string, error) { return "", os.ErrNotExist }
	if got := geminiAgent.commandFor("/Users/Jo Doe/bin/euthyne", missing); got != "'/Users/Jo Doe/bin/euthyne' hook gemini-cli" || !geminiAgent.isHook(got) {
		t.Errorf("hook command off PATH %q", got)
	}
	if !slices.Contains(geminiAgent.events, "AfterTool") || !geminiAgent.toolEvents["AfterTool"] {
		t.Fatal("AfterTool needs a matcher")
	}
}
