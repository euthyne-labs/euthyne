package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const openCodeTestSession = "ses_eac7bf3e6ffeOw9ID9r4FCPwYT"

var openCodeFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "opencode"))

func openCodePayload(t *testing.T, name, repo string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(openCodeFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(raw), "${REPO}", repo)
}

func openCodeMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	xdg, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdg)
	t.Setenv("OPENCODE_CONFIG", "")
	t.Setenv("OPENCODE_CONFIG_DIR", "")
	t.Setenv("OPENCODE_CONFIG_CONTENT", "")
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), xdg
}

func TestInitInstallsTheOpenCodePluginInTheRepository(t *testing.T) {
	m, _ := openCodeMachine(t)
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "opencode"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "OpenCode: Euthyne also records") || !strings.Contains(res.stdout, "OpenCode hooks installed") {
		t.Fatalf("init --agent opencode: %d %s%s", res.code, res.stdout, res.stderr)
	}
	plugin := filepath.Join(m.repo, ".opencode", "plugins", "euthyne.js")
	raw, err := os.ReadFile(plugin)
	if err != nil {
		t.Fatal(err)
	}
	if first, _, _ := strings.Cut(string(raw), "\n"); first != openCodePluginMarker || !strings.Contains(string(raw), `hook opencode"`) {
		t.Fatalf("plugin:\n%s", raw)
	}
	if b, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude")); !strings.Contains(string(b), ".opencode/plugins/euthyne.js") {
		t.Fatalf("exclude:\n%s", b)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "opencode"}, m.global...)...); res.code != 0 || !strings.Contains(res.stdout, "OpenCode hooks already in") {
		t.Fatalf("second init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if again, _ := os.ReadFile(plugin); !bytes.Equal(again, raw) {
		t.Fatal("a second init rewrote the plugin")
	}

	if res := euthyne(t, openCodePayload(t, "01-session-created.json", m.repo), append([]string{"hook", "opencode"}, m.global...)...); res.code != 0 || res.stdout != "" {
		t.Fatalf("hook opencode: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if signed, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", openCodeTestSession, "0*.json")); len(signed) != 1 {
		t.Fatalf("no OpenCode receipt: %v", signed)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook counters %+v", h)
	}
	if st := euthyne(t, "", append([]string{"status"}, m.global...)...); !strings.Contains(st.stdout, "OpenCode: recording") {
		t.Fatalf("status:\n%s", st.stdout)
	}

	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "opencode", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".opencode")); !os.IsNotExist(err) {
		t.Fatalf("the .opencode directory init created survived: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude")); strings.Contains(string(b), ".opencode/plugins/euthyne.js") {
		t.Fatalf("exclude line survived:\n%s", b)
	}
	cfg, err := config.Load(m.home)
	if err != nil || cfg.AgentAccepted(harnessOpenCode) {
		t.Fatalf("OpenCode still accepted after uninstall: %+v %v", cfg.Agents, err)
	}
}

func TestOpenCodeUserPluginRoundTrip(t *testing.T) {
	m, xdg := openCodeMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "opencode", "--hooks", "user"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	plugin := filepath.Join(xdg, "opencode", "plugins", "euthyne.js")
	if _, err := os.Stat(plugin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".opencode")); !os.IsNotExist(err) {
		t.Fatalf("a user-level install wrote into the repository: %v", err)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "opencode", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(xdg, "opencode")); !os.IsNotExist(err) {
		t.Fatalf("the OpenCode config directory init created survived: %v", err)
	}
	if info, err := os.Stat(xdg); err != nil || !info.IsDir() {
		t.Fatalf("XDG_CONFIG_HOME, which existed before init, was removed: %v", err)
	}
}

func TestOpenCodeKeepsWhatItDidNotWrite(t *testing.T) {
	m, xdg := openCodeMachine(t)
	dir := filepath.Join(xdg, "opencode", "plugins")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := "export const Mine = async () => ({});\n"
	if err := os.WriteFile(filepath.Join(dir, "euthyne.js"), []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "opencode", "--hooks", "user"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "was not written by euthyne") {
		t.Fatalf("init over a foreign plugin: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "euthyne.js")); string(b) != foreign {
		t.Fatalf("the foreign plugin changed:\n%s", b)
	}
	if removed, err := openCodeAgent.removeHooks(filepath.Join(dir, "euthyne.js")); err != nil || removed {
		t.Fatalf("removed a plugin euthyne did not write: %v %v", removed, err)
	}

	if err := os.MkdirAll(filepath.Join(m.repo, ".opencode", "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(m.repo, ".opencode", "plugins", "team.js")
	if err := os.WriteFile(other, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "opencode", "--hooks", "repo"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "opencode", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(other); string(b) != foreign {
		t.Fatal("uninstall touched another plugin in the same directory")
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".opencode", "plugins", "euthyne.js")); !os.IsNotExist(err) {
		t.Fatalf("the Euthyne plugin survived: %v", err)
	}
}

func TestOpenCodePluginInstallIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plugins", "euthyne.js")
	command := "'/Users/Jo Doe/bin/euthyne' hook opencode"
	if changed, err := openCodeAgent.installHooks(path, command); err != nil || !changed {
		t.Fatalf("first install %v %v", changed, err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), `const command = "'/Users/Jo Doe/bin/euthyne' hook opencode";`) {
		t.Fatalf("command not embedded as a JSON string:\n%s", raw)
	}
	if changed, err := openCodeAgent.installHooks(path, command); err != nil || changed {
		t.Fatalf("second install %v %v", changed, err)
	}
	if changed, err := openCodeAgent.installHooks(path, openCodeAgent.defaultCommand()); err != nil || !changed {
		t.Fatalf("a new command did not update the plugin: %v %v", changed, err)
	}
	if raw, _ := os.ReadFile(path); !strings.Contains(string(raw), `const command = "euthyne hook opencode";`) {
		t.Fatalf("plugin:\n%s", raw)
	}
	if removed, err := openCodeAgent.removeHooks(path); err != nil || !removed {
		t.Fatalf("remove %v %v", removed, err)
	}
	if removed, err := openCodeAgent.removeHooks(path); err != nil || removed {
		t.Fatalf("second remove %v %v", removed, err)
	}
}

func TestOpenCodeHookNeverDisruptsTheAgent(t *testing.T) {
	m, _ := openCodeMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "opencode"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	for _, stdin := range []string{"not json", `{"session_id":"s-bad","hook_event_name":"session.idle","cwd":"` + m.repo + `"}`, openCodePayload(t, "08-tool-execute-after-apply-patch.json", m.repo)} {
		res := euthyne(t, stdin, append([]string{"hook", "opencode"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook opencode disrupted the agent: exit %d %q %q", res.code, res.stdout, res.stderr)
		}
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 2 {
		t.Fatalf("hook counters %+v", h)
	}
}
