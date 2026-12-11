package main

import (
	"encoding/json"
	"encoding/json/jsontext"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
)

const codexTestSession = "01a14eab-8e69-74f0-972a-92c9e5b00e71"

var codexFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "codex"))

func codexPayload(t *testing.T, name, repo, codexHome string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(codexFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("${REPO}", repo, "${CODEX_HOME}", codexHome).Replace(string(raw))
}

func codexHooksIn(t *testing.T, path string) map[string]int {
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
			if codexAgent.hasHook([]jsontext.Value{g}) {
				counts[m.key]++
			}
		}
	}
	return counts
}

func TestInitInstallsCodexHooksInTheRepository(t *testing.T) {
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)

	res := euthyne(t, "", append([]string{"init", "--json", "--yes", "--accept-recording", "--no-otel", "--agent", "codex", "--server", srv.url, "--token", token}, global...)...)
	if res.code != 0 {
		t.Fatalf("init --agent codex: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "Codex: Euthyne also records") || !strings.Contains(res.stderr, "/hooks") || !strings.Contains(res.stderr, "Codex mandate preview") {
		t.Fatalf("init output lacks the Codex terms, trust step or preview:\n%s", res.stderr)
	}
	var out initJSON
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("init --json %q: %v", res.stdout, err)
	}
	hooksFile := filepath.Join(repo, ".codex", "hooks.json")
	if len(out.Agents) != 1 || out.Agents[0] != (agentInitJSON{Name: "codex", Hooks: "installed", HookSettings: hooksFile, Scope: hooksRepo}) || out.HookSettings != hooksFile {
		t.Fatalf("init agents %+v hook settings %q", out.Agents, out.HookSettings)
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "settings.local.json")); !os.IsNotExist(err) {
		t.Fatalf("Claude Code hooks installed with --agent codex: %v", err)
	}
	counts := codexHooksIn(t, hooksFile)
	for _, event := range codexAgent.events {
		if counts[event] != 1 {
			t.Fatalf("hooks for %s: %d, want 1 (%v)", event, counts[event], counts)
		}
	}
	raw, _ := os.ReadFile(hooksFile)
	if !strings.Contains(string(raw), `"timeout": 3`) || strings.Contains(string(raw), "matcher") {
		t.Fatalf("hooks file:\n%s", raw)
	}
	exclude, err := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude"))
	if err != nil || !strings.Contains(string(exclude), ".codex/hooks.json") {
		t.Fatalf("hooks file not git-ignored: %s %v", exclude, err)
	}
	cfg, err := config.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	codex, ok := cfg.Agent("codex")
	if !ok || codex.AcceptedAt == "" || codex.UserHooks != nil || !slices.Equal(codex.Created, []string{filepath.Dir(hooksFile), hooksFile}) {
		t.Fatalf("codex agent %+v %v", codex, ok)
	}

	again := euthyne(t, "", append([]string{"init", "--agent", "codex"}, global...)...)
	if again.code != 0 || !strings.Contains(again.stdout, "Codex hooks already in") || strings.Contains(again.stdout, "Type yes") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if counts := codexHooksIn(t, hooksFile); counts["Stop"] != 1 {
		t.Fatalf("second init duplicated hooks: %v", counts)
	}

	st := euthyne(t, "", append([]string{"status", "--json"}, global...)...)
	var status statusJSON
	if err := json.Unmarshal([]byte(st.stdout), &status); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(status.Agents, func(a agentStatus) bool { return a.Name == "codex" && a.State == agentWaitingTrust }) {
		t.Fatalf("status agents before the first Codex event %+v", status.Agents)
	}

	for _, name := range []string{"01-session-start.json", "04-post-tool-use-bash.json", "07-stop.json"} {
		res := euthyne(t, codexPayload(t, name, repo, codexHome), append([]string{"hook", "codex"}, global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook codex %s: exit %d %q %q", name, res.code, res.stdout, res.stderr)
		}
	}
	pending, err := filepath.Glob(filepath.Join(home, "spool", "*", codexTestSession, "0*.json"))
	if err != nil || len(pending) != 3 {
		t.Fatalf("codex receipts %v %v", pending, err)
	}
	if h := readHookErrors(home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	st = euthyne(t, "", append([]string{"status"}, global...)...)
	if !strings.Contains(st.stdout, "Codex: recording") {
		t.Fatalf("status after Codex events:\n%s", st.stdout)
	}

	un := euthyne(t, "", append([]string{"uninstall", "--agent", "codex", "--yes"}, global...)...)
	if un.code != 0 {
		t.Fatalf("uninstall --agent codex: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(hooksFile); !os.IsNotExist(err) {
		t.Fatalf("the hooks file init created is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".codex")); !os.IsNotExist(err) {
		t.Fatalf("the .codex directory init created is still there: %v", err)
	}
	if exclude, _ := os.ReadFile(filepath.Join(repo, ".git", "info", "exclude")); strings.Contains(string(exclude), ".codex/hooks.json") {
		t.Fatal("exclude line left after uninstall")
	}
	after, err := config.Load(home)
	if _, still := after.Agent("codex"); err != nil || still || len(after.Repos) != 1 || !after.Consented() {
		t.Fatalf("config after uninstall --agent codex %+v %v", after, err)
	}
	res = euthyne(t, codexPayload(t, "02-user-prompt-submit.json", repo, codexHome), append([]string{"hook", "codex"}, global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook codex after uninstall: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if again, _ := filepath.Glob(filepath.Join(home, "spool", "*", codexTestSession, "0*.json")); len(again) != 3 {
		t.Fatalf("recorded Codex after it was uninstalled: %v", again)
	}
}

func TestCodexUserHooksRoundTripByteForByte(t *testing.T) {
	codexHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	original := "{\n  \"description\": \"team hooks\",\n  \"hooks\": {\n    \"Stop\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"notify-send done\"\n          }\n        ]\n      }\n    ]\n  }\n}\n"
	hooksFile := filepath.Join(codexHome, "hooks.json")
	if err := os.WriteFile(hooksFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--agent", "claude-code", "--agent", "codex", "--hooks", "user", "--server", srv.url, "--token", token}, global...)...)
	if res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "Claude Code hooks installed") || !strings.Contains(res.stdout, "Codex hooks installed in "+hooksFile) {
		t.Fatalf("init output:\n%s", res.stdout)
	}
	settings, err := readObject(hooksFile)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := settings.get("hooks")
	hooks, _ := parseObject(raw)
	stop, _ := hooks.get("Stop")
	groups, _ := arrayValues(stop)
	if len(groups) != 2 || !strings.Contains(string(groups[0]), "notify-send done") || !codexAgent.hasHook(groups[1:]) {
		t.Fatalf("Euthyne's group must come after the existing one, Codex trust keys are positional: %s", stop)
	}
	if d, _ := settings.get("description"); string(d) != `"team hooks"` {
		t.Fatalf("description %s", d)
	}
	cfg, err := config.Load(home)
	if err != nil {
		t.Fatal(err)
	}
	codex, _ := cfg.Agent("codex")
	if codex.UserHooks == nil || codex.UserHooks.Settings != hooksFile || len(codex.UserHooks.Backups) != 1 || !strings.Contains(filepath.Base(codex.UserHooks.Backups[0]), "codex-hooks-") {
		t.Fatalf("codex user hooks %+v", codex.UserHooks)
	}
	if b, err := os.ReadFile(codex.UserHooks.Backups[0]); err != nil || string(b) != original {
		t.Fatalf("backup %q %v", b, err)
	}
	if cfg.UserHooks == nil || cfg.UserHooks.Settings == hooksFile {
		t.Fatalf("Claude Code user hooks %+v", cfg.UserHooks)
	}

	res = euthyne(t, "", append([]string{"uninstall", "--yes"}, global...)...)
	if res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(hooksFile); string(b) != original {
		t.Fatalf("Codex hooks file after uninstall:\n%s\nwant:\n%s", b, original)
	}
	if _, err := os.Stat(codex.UserHooks.Backups[0]); !os.IsNotExist(err) {
		t.Fatalf("backup left after uninstall: %v", err)
	}
	final, _ := config.Load(home)
	if c, ok := final.Agent("codex"); !ok || c.UserHooks != nil || final.UserHooks != nil {
		t.Fatalf("config after the last repository went: %+v %+v", c, final.UserHooks)
	}
}

func TestCodexHookNeedsItsOwnAcceptance(t *testing.T) {
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	res := euthyne(t, codexPayload(t, "01-session-start.json", m.repo, codexHome), append([]string{"hook", "codex"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook codex: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", codexTestSession, "0*.json")); len(spooled) != 0 {
		t.Fatalf("recorded Codex on a device that only accepted Claude Code: %v", spooled)
	}
	if h := readHookErrors(m.home); h.Errors != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".codex")); !os.IsNotExist(err) {
		t.Fatal("init without --agent codex touched .codex")
	}
	if entries, _ := os.ReadDir(codexHome); len(entries) != 0 {
		t.Fatalf("init without --agent codex wrote to CODEX_HOME: %v", entries)
	}

	withTTY(t, "no")
	res = euthyne(t, "", append([]string{"init", "--agent", "codex"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "Codex recording not accepted") {
		t.Fatalf("declined Codex terms: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".codex", "hooks.json")); !os.IsNotExist(err) {
		t.Fatal("Codex hooks installed although the Codex terms were declined")
	}
}

func TestCodexHookNeverDisruptsTheAgent(t *testing.T) {
	codexHome := t.TempDir()
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	t.Setenv("CLAUDE_PROJECT_DIR", "/definitely/not/the/repo")
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex"}, m.global...)...); res.code != 0 {
		t.Fatalf("init --agent codex: %d %s%s", res.code, res.stdout, res.stderr)
	}
	for _, stdin := range []string{"not json", `{"session_id":"s-bad","hook_event_name":"Stop","cwd":"` + m.repo + `","model":"gpt 5"}`, codexPayload(t, "06-post-tool-use-apply-patch.json", m.repo, codexHome)} {
		res := euthyne(t, stdin, append([]string{"hook", "codex"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook codex disrupted the agent: exit %d %q %q", res.code, res.stdout, res.stderr)
		}
	}
	h := readHookErrors(m.home)
	if h.Errors != 0 || h.Malformed != 2 {
		t.Fatalf("hook counters %+v", h)
	}
	if reduced, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", "s-bad", "0*.json")); len(reduced) != 1 {
		t.Fatalf("no reduced receipt for the malformed Codex payload: %v", reduced)
	}
	if signed, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", codexTestSession, "0*.json")); len(signed) != 1 {
		t.Fatalf("the apply_patch receipt was not signed (CLAUDE_PROJECT_DIR must not leak into Codex): %v", signed)
	}
}

func TestCodexAndClaudeHooksStayApart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if _, err := codexAgent.installHooks(path, "/home/dev/.local/bin/euthyne hook codex"); err != nil {
		t.Fatal(err)
	}
	if _, err := installHooks(path, hookCommand); err != nil {
		t.Fatal(err)
	}
	if changed, err := codexAgent.installHooks(path, codexAgent.defaultCommand()); err != nil || changed {
		t.Fatalf("a second Codex install added hooks again: %v %v", changed, err)
	}
	if removed, err := removeHooks(path); err != nil || !removed {
		t.Fatalf("removeHooks = %v %v", removed, err)
	}
	b, _ := os.ReadFile(path)
	if strings.Contains(string(b), "hook claude-code") || strings.Count(string(b), "hook codex") != len(codexAgent.events) {
		t.Fatalf("removing the Claude Code hooks touched the Codex ones:\n%s", b)
	}
	if removed, err := codexAgent.removeHooks(path); err != nil || !removed {
		t.Fatalf("codex removeHooks = %v %v", removed, err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "euthyne") {
		t.Fatalf("hooks left:\n%s", b)
	}
	for _, command := range []string{"euthyne hook codex", "'/Users/Jo Doe/bin/euthyne' hook codex"} {
		if !codexAgent.isHook(command) || isEuthyneHook(command) {
			t.Errorf("%q: codex %v claude %v", command, codexAgent.isHook(command), isEuthyneHook(command))
		}
	}
}

func TestCodexUninstallKeepsADirectoryItDidNotCreate(t *testing.T) {
	t.Setenv("CODEX_HOME", t.TempDir())
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	if err := os.MkdirAll(filepath.Join(m.repo, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex"}, m.global...)...); res.code != 0 {
		t.Fatalf("init --agent codex: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "codex", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall --agent codex: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".codex", "hooks.json")); !os.IsNotExist(err) {
		t.Fatalf("hooks file init created survived: %v", err)
	}
	if info, err := os.Stat(filepath.Join(m.repo, ".codex")); err != nil || !info.IsDir() {
		t.Fatalf("the .codex directory that existed before init was removed: %v", err)
	}
}

func TestEveryInstallableAgentHasACaptureAdapter(t *testing.T) {
	names := make([]string, len(agents))
	for i, a := range agents {
		names[i] = a.harness
	}
	if !slices.Equal(names, capture.Harnesses()) {
		t.Fatalf("install specs %v, capture adapters %v", names, capture.Harnesses())
	}
}
