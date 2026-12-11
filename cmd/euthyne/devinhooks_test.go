package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const devinTestTrajectory = "9b2f4c1e-5d7a-4e3b-8c6f-1a2b3c4d5e6f"

var devinFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "devin"))

func devinPayload(t *testing.T, name, repo string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(devinFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(raw), "${REPO}", repo)
}

func devinMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), filepath.Join(home, ".codeium", "windsurf", "hooks.json")
}

type devinEntry struct {
	Command    string `json:"command"`
	ShowOutput *bool  `json:"show_output"`
}

func devinHooksIn(t *testing.T, path string) map[string][]devinEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Hooks map[string][]devinEntry `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, raw)
	}
	return file.Hooks
}

func TestInitInstallsDevinHooksInTheWorkspace(t *testing.T) {
	m, _ := devinMachine(t)
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "devin-desktop"}, m.global...)...)
	if res.code != 0 {
		t.Fatalf("init --agent devin-desktop: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "Devin Desktop: Euthyne also records") || !strings.Contains(res.stdout, "Restricted Mode") {
		t.Fatalf("init output lacks the Devin Desktop terms or the Restricted Mode warning:\n%s", res.stdout)
	}
	hooksFile := filepath.Join(m.repo, ".devin", "hooks.json")
	hooks := devinHooksIn(t, hooksFile)
	for _, event := range devinAgent.events {
		entries := hooks[event]
		if len(entries) != 1 || entries[0].Command != devinAgent.defaultCommand() || entries[0].ShowOutput == nil || *entries[0].ShowOutput {
			t.Fatalf("hooks for %s: %+v", event, entries)
		}
	}
	if len(hooks) != len(devinAgent.events) {
		t.Fatalf("hooks %v", hooks)
	}
	raw, _ := os.ReadFile(hooksFile)
	if strings.Contains(string(raw), `"type"`) || strings.Contains(string(raw), "matcher") || strings.Contains(string(raw), `"hooks": [`) {
		t.Fatalf("hooks file is not in the Cascade format:\n%s", raw)
	}
	exclude, err := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude"))
	if err != nil || !strings.Contains(string(exclude), ".devin/hooks.json") {
		t.Fatalf("hooks file not git-ignored: %s %v", exclude, err)
	}

	again := euthyne(t, "", append([]string{"init", "--agent", "devin-desktop"}, m.global...)...)
	if again.code != 0 || !strings.Contains(again.stdout, "Devin Desktop hooks already in") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if hooks := devinHooksIn(t, hooksFile); len(hooks["post_run_command"]) != 1 {
		t.Fatalf("second init duplicated hooks: %v", hooks)
	}

	st := euthyne(t, "", append([]string{"status"}, m.global...)...)
	if !strings.Contains(st.stdout, "Devin Desktop: waiting for trust") || !strings.Contains(st.stdout, "Restricted Mode") {
		t.Fatalf("status before the first Cascade event:\n%s", st.stdout)
	}
	if err := os.WriteFile(filepath.Join(m.repo, "file.py"), []byte("import os\nimport sys\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"01-pre-user-prompt.json", "03-post-write-code.json", "04-post-run-command.json", "06-post-cascade-response.json"} {
		res := euthyne(t, devinPayload(t, name, m.repo), append([]string{"hook", "devin-desktop"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook devin-desktop %s: exit %d %q %q", name, res.code, res.stdout, res.stderr)
		}
	}
	pending, err := filepath.Glob(filepath.Join(m.home, "spool", "*", devinTestTrajectory, "0*.json"))
	if err != nil || len(pending) != 4 {
		t.Fatalf("Devin Desktop receipts %v %v", pending, err)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if st := euthyne(t, "", append([]string{"status"}, m.global...)...); !strings.Contains(st.stdout, "Devin Desktop: recording") {
		t.Fatalf("status after Cascade events:\n%s", st.stdout)
	}

	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "devin-desktop", "--yes"}, m.global...)...); un.code != 0 {
		t.Fatalf("uninstall --agent devin-desktop: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".devin")); !os.IsNotExist(err) {
		t.Fatalf("the .devin directory init created is still there: %v", err)
	}
	if exclude, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude")); strings.Contains(string(exclude), ".devin/hooks.json") {
		t.Fatal("exclude line left after uninstall")
	}
	res = euthyne(t, devinPayload(t, "04-post-run-command.json", m.repo), append([]string{"hook", "devin-desktop"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook after uninstall: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if again, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", devinTestTrajectory, "0*.json")); len(again) != 4 {
		t.Fatalf("recorded Devin Desktop after it was uninstalled: %v", again)
	}
}

func TestDevinUserHooksRoundTripByteForByte(t *testing.T) {
	m, hooksFile := devinMachine(t)
	if err := os.MkdirAll(filepath.Dir(hooksFile), 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"hooks":{"post_write_code":[{"command":"bash /Users/dev/hooks/format_code.sh","show_output":false}]}}`
	if err := os.WriteFile(hooksFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "devin-desktop", "--hooks", "user"}, m.global...)...)
	if res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	hooks := devinHooksIn(t, hooksFile)
	if len(hooks["post_write_code"]) != 2 || hooks["post_write_code"][0].Command != "bash /Users/dev/hooks/format_code.sh" {
		t.Fatalf("the existing hook was not kept first: %+v", hooks["post_write_code"])
	}
	cfg, err := config.Load(m.home)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := cfg.Agent("devin-desktop"); !ok || a.UserHooks == nil || a.UserHooks.Settings != hooksFile {
		t.Fatalf("devin-desktop agent %+v %v", a, ok)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "devin-desktop", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(hooksFile); string(b) != original {
		t.Fatalf("hooks file after uninstall:\n%s\nwant:\n%s", b, original)
	}
}

func TestDevinRefusesToShadowLegacyWorkspaceHooks(t *testing.T) {
	m, _ := devinMachine(t)
	legacy := filepath.Join(m.repo, ".windsurf", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	team := `{"hooks":{"pre_run_command":[{"command":"python3 /opt/hooks/block.py"}]}}`
	if err := os.WriteFile(legacy, []byte(team), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "devin-desktop"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, ".windsurf/hooks.json") || !strings.Contains(res.stderr, "--hooks user") {
		t.Fatalf("init over legacy workspace hooks: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".devin")); !os.IsNotExist(err) {
		t.Fatalf("wrote .devin while it would silence .windsurf/hooks.json: %v", err)
	}

	if err := os.WriteFile(legacy, []byte(`{"hooks":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "devin-desktop"}, m.global...)...); res.code != 0 {
		t.Fatalf("init over an empty legacy file: %d %s%s", res.code, res.stdout, res.stderr)
	}
}

func TestDevinRefusesATrackedWorkspaceHooksFile(t *testing.T) {
	m, _ := devinMachine(t)
	shared := filepath.Join(m.repo, ".devin", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(shared), 0o755); err != nil {
		t.Fatal(err)
	}
	team := "{\n  \"hooks\": {}\n}\n"
	if err := os.WriteFile(shared, []byte(team), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, m.repo, "add", ".devin/hooks.json")
	gitRun(t, m.repo, "commit", "-q", "-m", "team hooks")
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "devin-desktop"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "--hooks user") {
		t.Fatalf("init into a tracked hooks file: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(shared); string(b) != team {
		t.Fatalf("the shared hooks file changed:\n%s", b)
	}
}

func TestDevinHookNeverDisruptsTheAgent(t *testing.T) {
	m, _ := devinMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "devin-desktop"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	for _, stdin := range []string{"not json", `{"agent_action_name":"post_run_command","trajectory_id":"t-bad","tool_info":{"command_line":7}}`, devinPayload(t, "02-post-read-code.json", m.repo)} {
		res := euthyne(t, stdin, append([]string{"hook", "devin-desktop"}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook devin-desktop disrupted the agent: exit %d %q %q", res.code, res.stdout, res.stderr)
		}
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 2 {
		t.Fatalf("hook counters %+v", h)
	}
	if signed, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", devinTestTrajectory, "0*.json")); len(signed) != 1 {
		t.Fatalf("the post_read_code receipt was not signed: %v", signed)
	}
}

func TestDevinHookNeedsItsOwnAcceptance(t *testing.T) {
	m, _ := devinMachine(t)
	res := euthyne(t, devinPayload(t, "04-post-run-command.json", m.repo), append([]string{"hook", "devin-desktop"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook devin-desktop: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", devinTestTrajectory, "0*.json")); len(spooled) != 0 {
		t.Fatalf("recorded Devin Desktop on a device that only accepted Claude Code: %v", spooled)
	}
}

func TestDevinHooksStayApartFromOtherAgents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	if _, err := devinAgent.installHooks(path, "'/Users/Jo Doe/.local/bin/euthyne' hook devin-desktop"); err != nil {
		t.Fatal(err)
	}
	if changed, err := devinAgent.installHooks(path, devinAgent.defaultCommand()); err != nil || changed {
		t.Fatalf("a second install added hooks again: %v %v", changed, err)
	}
	for _, other := range []agentSpec{claudeAgent, codexAgent} {
		if removed, err := other.removeHooks(path); err != nil || removed {
			t.Fatalf("%s removeHooks touched the Devin Desktop hooks: %v %v", other.harness, removed, err)
		}
	}
	if removed, err := devinAgent.removeHooks(path); err != nil || !removed {
		t.Fatalf("devin removeHooks = %v %v", removed, err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "euthyne") {
		t.Fatalf("hooks left:\n%s", b)
	}
	for _, command := range []string{"euthyne hook devin-desktop", "/opt/homebrew/bin/euthyne hook devin-desktop"} {
		if !devinAgent.isHook(command) || codexAgent.isHook(command) || isEuthyneHook(command) {
			t.Errorf("%q: devin %v codex %v claude %v", command, devinAgent.isHook(command), codexAgent.isHook(command), isEuthyneHook(command))
		}
	}
}

func TestDevinHookCommandIsAbsolute(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "Cellar", "euthyne")
	link := filepath.Join(dir, "bin", "euthyne")
	for _, p := range []string{exe, link} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	found := func(p string) func(string) (string, error) {
		return func(string) (string, error) { return p, nil }
	}
	missing := func(string) (string, error) { return "", exec.ErrNotFound }
	args := " hook devin-desktop"
	cases := []struct {
		name     string
		exe      string
		lookPath func(string) (string, error)
		want     string
	}{
		{"on PATH through a symlink keeps the PATH entry", exe, found(link), link + args},
		{"not on PATH", exe, missing, exe + args},
		{"relative PATH entry", exe, found("euthyne"), exe + args},
		{"a test or go run binary", filepath.Join(dir, "euthyne.test"), missing, devinAgent.defaultCommand()},
	}
	for _, c := range cases {
		if got := devinAgent.commandFor(c.exe, c.lookPath); got != c.want {
			t.Errorf("%s: commandFor = %q, want %q", c.name, got, c.want)
		}
	}
	if got := claudeAgent.commandFor(exe, found(link)); got != hookCommand {
		t.Errorf("Claude Code stopped using the bare command: %q", got)
	}
}
