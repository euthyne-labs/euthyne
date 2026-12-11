package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const antigravityTestSession = "4e999e5a-2203-413d-a4ac-76c45c167ea8"

var antigravityFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "antigravity"))

func antigravityMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), filepath.Join(home, ".gemini")
}

func antigravityPayload(t *testing.T, name, repo, gemini string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(antigravityFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReplacer("${REPO}", repo, "${GEMINI}", gemini).Replace(string(raw))
}

func antigravityCommands(t *testing.T, path string) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file map[string]map[string][]struct {
		Command string `json:"command"`
		Matcher string `json:"matcher"`
		Hooks   []struct {
			Command string `json:"command"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("%s: %v\n%s", path, err, raw)
	}
	out := map[string][]string{}
	for name, events := range file {
		for event, handlers := range events {
			for _, h := range handlers {
				if h.Command != "" {
					out[name+"."+event] = append(out[name+"."+event], h.Command)
				}
				for _, nested := range h.Hooks {
					out[name+"."+event+"["+h.Matcher+"]"] = append(out[name+"."+event+"["+h.Matcher+"]"], nested.Command)
				}
			}
		}
	}
	return out
}

func TestInitInstallsAntigravityHooksInTheRepository(t *testing.T) {
	m, gemini := antigravityMachine(t)
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "antigravity"}, m.global...)...)
	if res.code != 0 {
		t.Fatalf("init --agent antigravity: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if out := res.stdout + res.stderr; !strings.Contains(out, "Antigravity: Euthyne also records") || !strings.Contains(out, "Antigravity mandate preview") {
		t.Fatalf("init output lacks the Antigravity terms or preview:\n%s%s", res.stdout, res.stderr)
	}
	hooksFile := filepath.Join(m.repo, ".agents", "hooks.json")
	got := antigravityCommands(t, hooksFile)
	want := map[string][]string{
		"euthyne.SessionStart":   {"euthyne hook antigravity SessionStart"},
		"euthyne.PostToolUse[*]": {"euthyne hook antigravity PostToolUse"},
		"euthyne.Stop":           {"euthyne hook antigravity Stop"},
	}
	if len(got) != len(want) {
		t.Fatalf("hooks %v, want %v", got, want)
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Fatalf("hooks %v, want %v", got, want)
		}
	}
	if exclude, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude")); !strings.Contains(string(exclude), ".agents/hooks.json") {
		t.Fatalf("hooks file not git-ignored: %s", exclude)
	}
	if _, err := os.Stat(gemini); !os.IsNotExist(err) {
		t.Fatalf("a repository install touched ~/.gemini: %v", err)
	}

	again := euthyne(t, "", append([]string{"init", "--agent", "antigravity"}, m.global...)...)
	if again.code != 0 || !strings.Contains(again.stdout, "Antigravity hooks already in") {
		t.Fatalf("second init: %d %s%s", again.code, again.stdout, again.stderr)
	}
	if got := antigravityCommands(t, hooksFile); len(got["euthyne.Stop"]) != 1 {
		t.Fatalf("second init duplicated hooks: %v", got)
	}

	t.Chdir(filepath.Join(m.repo, ".agents"))
	for _, step := range []struct{ file, event string }{
		{"01-session-start.json", "SessionStart"},
		{"05-post-tool-use-run-command.json", "PostToolUse"},
		{"06-stop.json", "Stop"},
	} {
		res := euthyne(t, antigravityPayload(t, step.file, m.repo, gemini), append([]string{"hook", "antigravity", step.event}, m.global...)...)
		if res.code != 0 || res.stdout != "" || res.stderr != "" {
			t.Fatalf("hook antigravity %s: exit %d %q %q", step.event, res.code, res.stdout, res.stderr)
		}
	}
	if pending, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", antigravityTestSession, "0*.json")); len(pending) != 3 {
		t.Fatalf("antigravity receipts %v", pending)
	}
	if h := readHookErrors(m.home); h.Errors != 0 || h.Malformed != 0 {
		t.Fatalf("hook errors %+v", h)
	}
	if st := euthyne(t, "", append([]string{"status"}, m.global...)...); !strings.Contains(st.stdout, "Antigravity: recording") {
		t.Fatalf("status after Antigravity events:\n%s", st.stdout)
	}

	t.Chdir(m.repo)
	if un := euthyne(t, "", append([]string{"uninstall", "--agent", "antigravity", "--yes"}, m.global...)...); un.code != 0 {
		t.Fatalf("uninstall --agent antigravity: %d %s%s", un.code, un.stdout, un.stderr)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".agents")); !os.IsNotExist(err) {
		t.Fatalf("the .agents directory init created is still there: %v", err)
	}
	after, err := config.Load(m.home)
	if _, still := after.Agent("antigravity"); err != nil || still {
		t.Fatalf("config after uninstall %+v %v", after, err)
	}
}

func TestAntigravityHookWithoutAnEventRecordsNothing(t *testing.T) {
	m, gemini := antigravityMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "antigravity"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	res := euthyne(t, antigravityPayload(t, "06-stop.json", m.repo, gemini), append([]string{"hook", "antigravity"}, m.global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook antigravity without an event disrupted the agent: %d %q %q", res.code, res.stdout, res.stderr)
	}
	if h := readHookErrors(m.home); h.Errors != 1 {
		t.Fatalf("hook counters %+v", h)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", antigravityTestSession)); len(spooled) != 0 {
		t.Fatalf("recorded without an event name: %v", spooled)
	}
}

func TestAntigravityUserHooksLeaveOtherHooksAndGeminiCLIAlone(t *testing.T) {
	m, gemini := antigravityMachine(t)
	if err := os.MkdirAll(filepath.Join(gemini, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	geminiSettings := filepath.Join(gemini, "settings.json")
	geminiBefore := `{"hooks":{"AfterTool":[{"hooks":[{"type":"command","command":"euthyne hook gemini"}]}]}}`
	if err := os.WriteFile(geminiSettings, []byte(geminiBefore), 0o600); err != nil {
		t.Fatal(err)
	}
	hooksFile := filepath.Join(gemini, "config", "hooks.json")
	original := `{"orca-status":{"Stop":[{"type":"command","command":"/bin/sh orca.sh","timeout":10}],"PostToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"/bin/sh orca.sh"}]}]}}`
	if err := os.WriteFile(hooksFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "antigravity", "--hooks", "user"}, m.global...)...)
	if res.code != 0 {
		t.Fatalf("init --hooks user: %d %s%s", res.code, res.stdout, res.stderr)
	}
	got := antigravityCommands(t, hooksFile)
	if !slices.Equal(got["orca-status.Stop"], []string{"/bin/sh orca.sh"}) || len(got["euthyne.Stop"]) != 1 || len(got["euthyne.PostToolUse[*]"]) != 1 {
		t.Fatalf("user hooks %v", got)
	}
	if _, err := os.Stat(filepath.Join(m.repo, ".agents")); !os.IsNotExist(err) {
		t.Fatalf("a user install wrote repository hooks: %v", err)
	}
	if b, _ := os.ReadFile(geminiSettings); string(b) != geminiBefore {
		t.Fatalf("Gemini CLI settings changed:\n%s", b)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "antigravity", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(hooksFile); string(b) != original {
		t.Fatalf("hooks file after uninstall:\n%s\nwant:\n%s", b, original)
	}
	if b, _ := os.ReadFile(geminiSettings); string(b) != geminiBefore {
		t.Fatalf("Gemini CLI settings changed by uninstall:\n%s", b)
	}
}

func TestAntigravityHooksAreFoundAndRemovedWhateverTheCommand(t *testing.T) {
	for _, command := range []string{
		antigravityAgent.defaultCommand(),
		"/home/dev/.local/bin/euthyne hook antigravity",
		"'/Users/Jo Doe/.local/bin/euthyne' hook antigravity",
	} {
		path := filepath.Join(t.TempDir(), "hooks.json")
		mine := `{"euthyne":{"Stop":[{"type":"command","command":"say done"}]}}`
		if err := os.WriteFile(path, []byte(mine), 0o644); err != nil {
			t.Fatal(err)
		}
		if changed, err := antigravityAgent.installHooks(path, command); err != nil || !changed {
			t.Fatalf("%q: install = %v %v", command, changed, err)
		}
		if changed, err := antigravityAgent.installHooks(path, antigravityAgent.defaultCommand()); err != nil || changed {
			t.Fatalf("%q: a second install added hooks again: %v %v", command, changed, err)
		}
		if changed, err := installHooks(path, hookCommand); err != nil || !changed {
			t.Fatalf("claude install alongside: %v %v", changed, err)
		}
		if removed, err := removeHooks(path); err != nil || !removed {
			t.Fatalf("claude remove: %v %v", removed, err)
		}
		if removed, err := antigravityAgent.removeHooks(path); err != nil || !removed {
			t.Fatalf("%q: remove = %v %v", command, removed, err)
		}
		got := antigravityCommands(t, path)
		if len(got) != 1 || !slices.Equal(got["euthyne.Stop"], []string{"say done"}) {
			t.Fatalf("%q: after uninstall %v", command, got)
		}
		if !antigravityAgent.isHook(command+" Stop") || isEuthyneHook(command+" Stop") || codexAgent.isHook(command+" Stop") {
			t.Errorf("%q: hook ownership is ambiguous", command)
		}
	}
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(path, []byte(`{"euthyne":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := antigravityAgent.installHooks(path, antigravityAgent.defaultCommand()); err == nil {
		t.Fatal("installed into a hook entry that is not an object")
	}
}
