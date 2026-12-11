package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const hermesTestSession = "20261019_101500_3f9a2c1d"

var hermesFixtures, _ = filepath.Abs(filepath.Join("..", "..", "internal", "capture", "testdata", "hermes"))

func hermesMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	hermesHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HERMES_HOME", hermesHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), hermesHome
}

func hermesPayload(t *testing.T, name, repo string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(hermesFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(raw), "${REPO}", repo)
}

func TestHermesYAMLHooksRoundTrip(t *testing.T) {
	command := "'/Users/Jo Doe/.local/bin/euthyne' hook hermes"
	cases := map[string]string{
		"no file":                    "",
		"no hooks":                   "model:\n  default: anthropic/claude-sonnet-4.6\ntoolsets:\n- hermes-cli\n",
		"null hooks":                 "# my config\nhooks:\nmodel: x\n",
		"other hooks, indented list": "hooks:\n  pre_tool_call:\n    - matcher: \"terminal\"\n      command: \"~/.hermes/agent-hooks/block.sh\"\n      timeout: 5\n  post_tool_call:\n    - command: ~/.hermes/agent-hooks/format.sh\nhooks_auto_accept: false\n",
		"other hooks, flush list":    "hooks:\n    on_session_start:\n    - command: '/opt/log.sh'\n    outbound:\n      url: https://example.com\ndisplay:\n  skin: dark\n",
		"crlf":                       "model: x\r\nhooks:\r\n  post_tool_call:\r\n  - command: notify\r\n",
	}
	for name, original := range cases {
		t.Run(name, func(t *testing.T) {
			added, changed, err := hermesAgent.addYAMLHooks("config.yaml", []byte(original), command)
			if err != nil || !changed {
				t.Fatalf("add: %v %v", changed, err)
			}
			for _, e := range hermesAgent.events {
				if !strings.Contains(string(added), e+":") {
					t.Fatalf("event %s missing:\n%s", e, added)
				}
			}
			if strings.Count(string(added), "hook hermes") != len(hermesAgent.events) {
				t.Fatalf("want one entry per event:\n%s", added)
			}
			if !strings.Contains(original, "\r\n") && strings.Contains(string(added), "\r") || strings.Contains(original, "\r\n") && strings.Count(string(added), "\n") != strings.Count(string(added), "\r\n") {
				t.Fatalf("line endings changed:\n%q", added)
			}
			again, changed, err := hermesAgent.addYAMLHooks("config.yaml", added, hermesAgent.defaultCommand())
			if err != nil || changed || string(again) != string(added) {
				t.Fatalf("second add changed the file: %v %v\n%s", changed, err, again)
			}
			removed, changed, err := hermesAgent.removeYAMLHooks("config.yaml", added)
			if err != nil || !changed {
				t.Fatalf("remove: %v %v", changed, err)
			}
			want := original
			if name == "null hooks" {
				want = "# my config\nmodel: x\n"
			}
			if string(removed) != want {
				t.Fatalf("after remove:\n%q\nwant:\n%q", removed, want)
			}
		})
	}
}

func TestHermesYAMLHooksKeepEntriesHermesRewrote(t *testing.T) {
	rewritten := "hooks:\n  on_session_start:\n  - command: /usr/local/bin/euthyne hook hermes\n    timeout: 60\n  post_tool_call:\n  - {command: 'euthyne hook hermes'}\n  - command: notify\n"
	removed, changed, err := hermesAgent.removeYAMLHooks("config.yaml", []byte(rewritten))
	if err != nil || !changed {
		t.Fatalf("remove: %v %v", changed, err)
	}
	if string(removed) != "hooks:\n  post_tool_call:\n  - command: notify\n" {
		t.Fatalf("after remove:\n%s", removed)
	}
	if _, changed, _ := hermesAgent.removeYAMLHooks("config.yaml", []byte("hooks:\n  post_tool_call:\n  - command: noteuthyne hook hermes\n")); changed {
		t.Fatal("removed a hook that is not euthyne's")
	}
}

func TestHermesYAMLHooksRefuseWhatTheyCannotEditSafely(t *testing.T) {
	cases := map[string]string{
		"inline hooks":    "hooks: {post_tool_call: [{command: x}]}\n",
		"two hooks":       "hooks:\n  a:\n  - command: x\nhooks:\n",
		"quoted key":      "\"hooks\":\n  post_tool_call:\n  - command: x\n",
		"hooks list":      "hooks:\n  - command: x\n",
		"flush list":      "hooks:\n- command: x\n",
		"inline event":    "hooks:\n  post_tool_call: [{command: x}]\n",
		"event mapping":   "hooks:\n  post_tool_call:\n    command: x\n",
		"tab indent":      "hooks:\n\tpost_tool_call:\n",
		"two documents":   "model: x\n---\nhooks:\n",
		"top level list":  "- a\n- b\n",
		"top level flow":  "{model: x}\n",
		"odd child":       "hooks:\n  ? complex\n",
		"outdented child": "hooks:\n    post_tool_call:\n  pre_tool_call:\n",
	}
	for name, raw := range cases {
		if _, _, err := hermesAgent.addYAMLHooks("config.yaml", []byte(raw), hermesAgent.defaultCommand()); err == nil {
			t.Errorf("%s: added hooks to\n%s", name, raw)
		}
	}
}

func TestHermesInitRecordsAndUninstallRestores(t *testing.T) {
	m, hermesHome := hermesMachine(t)
	configFile := filepath.Join(hermesHome, "config.yaml")
	original := "model:\n  default: anthropic/claude-sonnet-4.6\nhooks:\n  pre_tool_call:\n    - matcher: terminal\n      command: ~/.hermes/agent-hooks/block.sh\n"
	if err := os.WriteFile(configFile, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--agent", "hermes"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Hermes Agent: Euthyne also records") || !strings.Contains(res.stdout, "hermes --accept-hooks") {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	installed, _ := os.ReadFile(configFile)
	if !strings.Contains(string(installed), "  post_tool_call:\n    - command: \"euthyne hook hermes\"\n") || !strings.Contains(string(installed), "~/.hermes/agent-hooks/block.sh") {
		t.Fatalf("config after init:\n%s", installed)
	}
	cfg, err := config.Load(m.home)
	if err != nil || !cfg.AgentAccepted(harnessHermes) {
		t.Fatalf("Hermes not accepted: %+v %v", cfg.Agents, err)
	}
	if a, _ := cfg.Agent(harnessHermes); a.UserHooks == nil || a.UserHooks.Settings != configFile || len(a.UserHooks.Backups) != 1 {
		t.Fatalf("installed agent %+v", a)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--agent", "hermes"}, m.global...)...); res.code != 0 || !strings.Contains(res.stdout, "Hermes Agent hooks already in") {
		t.Fatalf("second init: %d %s%s", res.code, res.stdout, res.stderr)
	}

	if res := euthyne(t, hermesPayload(t, "01-on-session-start.json", m.repo), append([]string{"hook", "hermes"}, m.global...)...); res.code != 0 || res.stdout != "" {
		t.Fatalf("hook: %d %q %s", res.code, res.stdout, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", hermesTestSession, "0*.json")); len(spooled) != 1 {
		t.Fatalf("spooled Hermes receipts %v", spooled)
	}
	if _, err := os.Stat(seenPath(m.home, harnessHermes)); err != nil {
		t.Fatalf("no first-receipt marker: %v", err)
	}

	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "hermes", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(configFile); string(b) != original {
		t.Fatalf("config after uninstall:\n%s\nwant:\n%s", b, original)
	}
	if info, _ := os.Stat(configFile); info.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}

func TestHermesConfigInitCreatedGoesAway(t *testing.T) {
	m, hermesHome := hermesMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--agent", "hermes"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	configFile := filepath.Join(hermesHome, "config.yaml")
	if info, err := os.Stat(configFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config init created: %v %v", info, err)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "hermes", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(configFile); !os.IsNotExist(err) {
		t.Fatalf("the config file init created is still there: %v", err)
	}
	if info, err := os.Stat(hermesHome); err != nil || !info.IsDir() {
		t.Fatalf("HERMES_HOME, which existed before init, was removed: %v", err)
	}
}

func TestInitWritesNothingWhenTheHermesConfigCannotBeEdited(t *testing.T) {
	m, hermesHome := hermesMachine(t)
	configFile := filepath.Join(hermesHome, "config.yaml")
	broken := "hooks: {post_tool_call: [{command: notify}]}\n"
	if err := os.WriteFile(configFile, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--agent", "claude-code", "--agent", "hermes"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "written inline") {
		t.Fatalf("init with an inline hooks block: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(configFile); string(b) != broken {
		t.Fatalf("config changed:\n%s", b)
	}
	if cfg, err := config.Load(m.home); err != nil || slices.ContainsFunc(cfg.Agents, func(a config.Agent) bool { return a.UserHooks != nil }) {
		t.Fatalf("config after a failed init %+v %v", cfg.Agents, err)
	}
	if backups, _ := filepath.Glob(filepath.Join(m.home, "backups", "*")); len(backups) != 0 {
		t.Fatalf("orphan backups %v", backups)
	}
}
