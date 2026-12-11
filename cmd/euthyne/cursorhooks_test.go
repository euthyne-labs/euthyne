package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const cursorTestSession = "8f0c3e7a-5b1d-4c2e-9a6f-2d7b1e4c9a10"

var cursorFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "cursor"))

func cursorPayload(t *testing.T, name, repo string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(cursorFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("${REPO}", repo, "${CURSOR_DIR}", filepath.Join(os.Getenv("HOME"), ".cursor")).Replace(string(raw))
}

func cursorMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	userHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", userHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), filepath.Join(userHome, ".cursor")
}

type cursorHooksFile struct {
	Version int                         `json:"version"`
	Hooks   map[string][]map[string]any `json:"hooks"`
}

func cursorHooksIn(t *testing.T, path string) cursorHooksFile {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f cursorHooksFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, raw)
	}
	return f
}

func TestInitInstallsCursorHooksInTheRepository(t *testing.T) {
	m, _ := cursorMachine(t)
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "cursor"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Cursor: Euthyne also records") || !strings.Contains(res.stdout, "Cursor mandate preview") {
		t.Fatalf("init --agent cursor: %d %s%s", res.code, res.stdout, res.stderr)
	}
	hooksFile := filepath.Join(m.repo, ".cursor", "hooks.json")
	f := cursorHooksIn(t, hooksFile)
	if f.Version != 1 || len(f.Hooks) != len(cursorAgent.events) {
		t.Fatalf("hooks file %+v", f)
	}
	for _, event := range cursorAgent.events {
		entries := f.Hooks[event]
		if len(entries) != 1 || entries[0]["type"] != "command" || !cursorAgent.isHook(entries[0]["command"].(string)) || entries[0]["hooks"] != nil {
			t.Fatalf("hooks for %s: %+v", event, entries)
		}
	}
	exclude, err := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude"))
	if err != nil || !strings.Contains(string(exclude), ".cursor/hooks.json") {
		t.Fatalf("hooks file not git-ignored: %s %v", exclude, err)
	}

	again := euthyne(t, "", append([]string{"init", "--agent", "cursor"}, m.global...)...)
	if again.code != 0 || !strings.Contains(again.stdout, "Cursor hooks already in") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if f := cursorHooksIn(t, hooksFile); len(f.Hooks["stop"]) != 1 {
		t.Fatalf("second init duplicated hooks: %+v", f.Hooks)
	}

	for _, name := range []string{"01-session-start.json", "02-before-submit-prompt.json", "03-post-tool-use-shell.json", "08-stop.json"} {
		res := euthyne(t, cursorPayload(t, name, m.repo), append([]string{"hook", "cursor"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook cursor %s: exit %d %q %q", name, res.code, res.stdout, res.stderr)
		}
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", cursorTestSession, "0*.json")); len(spooled) != 4 {
		t.Fatalf("cursor receipts %v", spooled)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if st := euthyne(t, "", append([]string{"status"}, m.global...)...); !strings.Contains(st.stdout, "Cursor: recording") {
		t.Fatalf("status after Cursor events:\n%s", st.stdout)
	}

	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "cursor", "--yes"}, m.global...)...); un.code != 0 {
		t.Fatalf("uninstall --agent cursor: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".cursor")); !os.IsNotExist(err) {
		t.Fatalf("the .cursor directory init created is still there: %v", err)
	}
	after, err := config.Load(m.home)
	if _, still := after.Agent("cursor"); err != nil || still || !after.Consented() {
		t.Fatalf("config after uninstall --agent cursor %+v %v", after, err)
	}
	if res := euthyne(t, cursorPayload(t, "08-stop.json", m.repo), append([]string{"hook", "cursor"}, m.global...)...); res.code != 0 {
		t.Fatalf("hook cursor after uninstall: %d %s", res.code, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", cursorTestSession, "0*.json")); len(spooled) != 4 {
		t.Fatalf("recorded Cursor after it was uninstalled: %v", spooled)
	}
}

func TestCursorUserHooksKeepOtherHooksAndRoundTrip(t *testing.T) {
	m, cursorDir := cursorMachine(t)
	if err := os.MkdirAll(cursorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksFile := filepath.Join(cursorDir, "hooks.json")
	original := "{\n  \"version\": 1,\n  \"hooks\": {\n    \"stop\": [\n      {\n        \"command\": \"./hooks/audit.sh\"\n      }\n    ]\n  }\n}\n"
	if err := os.WriteFile(hooksFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "cursor", "--hooks", "user"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Cursor hooks installed in "+hooksFile) {
		t.Fatalf("init --hooks user: %d %s%s", res.code, res.stdout, res.stderr)
	}
	f := cursorHooksIn(t, hooksFile)
	if len(f.Hooks["stop"]) != 2 || f.Hooks["stop"][0]["command"] != "./hooks/audit.sh" || len(f.Hooks["sessionStart"]) != 1 {
		t.Fatalf("user hooks %+v", f.Hooks)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".cursor")); !os.IsNotExist(err) {
		t.Fatalf("--hooks user wrote repository hooks: %v", err)
	}
	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "cursor", "--yes"}, m.global...)...); un.code != 0 {
		t.Fatalf("uninstall: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if b, _ := os.ReadFile(hooksFile); string(b) != original {
		t.Fatalf("hooks file after uninstall:\n%s\nwant:\n%s", b, original)
	}
}

func TestCursorRefusesATrackedRepositoryHooksFile(t *testing.T) {
	m, _ := cursorMachine(t)
	shared := filepath.Join(m.repo, ".cursor", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(shared), 0o755); err != nil {
		t.Fatal(err)
	}
	team := "{\n  \"version\": 1,\n  \"hooks\": {}\n}\n"
	if err := os.WriteFile(shared, []byte(team), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, m.repo, "add", ".cursor/hooks.json")
	gitRun(t, m.repo, "commit", "-q", "-m", "team hooks")
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "cursor"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "--hooks user") {
		t.Fatalf("init into a tracked hooks file: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(shared); string(b) != team {
		t.Fatalf("the shared hooks file changed:\n%s", b)
	}
}

func TestClaudeCodeHookSkipsCursorPayloadsOnlyOnceCursorIsInstalled(t *testing.T) {
	m, _ := cursorMachine(t)
	payload := strings.Replace(cursorPayload(t, "03-post-tool-use-shell.json", m.repo), `"conversation_id"`, `"session_id": "`+cursorTestSession+`", "conversation_id"`, 1)
	spooled := func() []string {
		files, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", cursorTestSession, "0*.json"))
		return files
	}
	res := euthyne(t, payload, append([]string{"hook", "claude-code"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook claude-code: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if got := spooled(); len(got) != 1 {
		t.Fatalf("without euthyne init --agent cursor a Cursor run of the Claude Code hook must still record: %v", got)
	}
	if init := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "cursor"}, m.global...)...); init.code != 0 {
		t.Fatalf("init --agent cursor: %d %s%s", init.code, init.stdout, init.stderr)
	}
	res = euthyne(t, payload, append([]string{"hook", "claude-code"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook claude-code: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if h := readHookErrors(m.home); h.Errors != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if got := spooled(); len(got) != 1 {
		t.Fatalf("a Cursor payload was recorded twice: %v", got)
	}
	if log, _ := os.ReadFile(filepath.Join(m.home, hookLogName)); !strings.Contains(string(log), "skipped: a Claude Code hook ran inside Cursor") {
		t.Fatalf("the skip left no line in hook.log:\n%s", log)
	}
}
