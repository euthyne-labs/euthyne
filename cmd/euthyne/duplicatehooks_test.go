package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const absoluteUserHooks = `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/Users/me/My Tools/euthyne' hook claude-code"}]}]}}`

func TestInitSkipsRepoHooksWhenUserSettingsRunThem(t *testing.T) {
	claudeDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	userSettings := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(userSettings, []byte(absoluteUserHooks), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	global := []string{"--home", t.TempDir(), "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)

	res := euthyne(t, "", append([]string{"init", "--json", "--yes", "--accept-recording", "--no-otel", "--hooks", "repo", "--server", srv.url, "--token", token}, global...)...)
	if res.code != 0 {
		t.Fatalf("init --hooks repo: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	var out initJSON
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("init --json %q: %v", res.stdout, err)
	}
	if out.HookSettings != userSettings || out.Hooks != "already installed" || len(out.Agents) != 1 || out.Agents[0].Scope != hooksUser {
		t.Fatalf("init result %+v", out)
	}
	if !strings.Contains(res.stderr, "already run from your user settings") {
		t.Fatalf("init output does not say the user hooks run:\n%s", res.stderr)
	}
	if !strings.Contains(res.stderr, "are incomplete") {
		t.Fatalf("init does not warn about the partial user hooks:\n%s", res.stderr)
	}
	if claudeAgent.hooksIn(filepath.Join(repo, ".claude", "settings.local.json")) {
		t.Fatal("init wrote repository hooks next to the user-level ones")
	}
	if b, _ := os.ReadFile(userSettings); string(b) != absoluteUserHooks {
		t.Fatalf("init touched the user settings:\n%s", b)
	}
}

func TestInitHooksUserRemovesRepoHooksAndStatusWarnsOnBoth(t *testing.T) {
	claudeDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	userSettings := filepath.Join(claudeDir, "settings.json")
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	repoSettings := filepath.Join(repo, ".claude", "settings.local.json")
	global := []string{"--home", t.TempDir(), "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)

	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--hooks", "repo", "--server", srv.url, "--token", token}, global...)...); res.code != 0 {
		t.Fatalf("init --hooks repo: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !claudeAgent.hooksIn(repoSettings) {
		t.Fatal("no repository hooks after init --hooks repo")
	}
	other := newSliceRepo(t)
	otherSettings := filepath.Join(other, ".claude", "settings.local.json")
	t.Chdir(other)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--hooks", "repo", "--server", srv.url}, global...)...); res.code != 0 {
		t.Fatalf("init --hooks repo in a second repository: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	t.Chdir(repo)
	if err := os.WriteFile(userSettings, []byte(absoluteUserHooks), 0o644); err != nil {
		t.Fatal(err)
	}
	var st statusJSON
	res := euthyne(t, "", append([]string{"status", "--json"}, global...)...)
	if err := json.Unmarshal([]byte(res.stdout), &st); err != nil {
		t.Fatalf("status --json %q: %v", res.stdout, err)
	}
	if len(st.DuplicateHooks) != 1 || st.DuplicateHooks[0].User != userSettings || len(st.DuplicateHooks[0].Repos) != 2 {
		t.Fatalf("status duplicates %+v", st.DuplicateHooks)
	}
	if res := euthyne(t, "", append([]string{"status"}, global...)...); !strings.Contains(res.stdout, "recorded twice") {
		t.Fatalf("status does not warn about both scopes:\n%s", res.stdout)
	}

	res = euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--hooks", "user", "--server", srv.url}, global...)...)
	if res.code != 0 {
		t.Fatalf("init --hooks user: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "hooks removed from "+repoSettings) {
		t.Fatalf("init does not report the removed repository hooks:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "! Claude Code hooks also run from "+otherSettings) {
		t.Fatalf("init does not warn about the other repository:\n%s", res.stdout)
	}
	if claudeAgent.hooksIn(repoSettings) || !claudeAgent.hooksIn(userSettings) {
		t.Fatal("hooks are still in the current repository")
	}
	if !claudeAgent.hooksIn(otherSettings) {
		t.Fatal("init removed the hooks of another repository")
	}
	res = euthyne(t, "", append([]string{"status", "--json"}, global...)...)
	st = statusJSON{}
	if err := json.Unmarshal([]byte(res.stdout), &st); err != nil || len(st.DuplicateHooks) != 1 || len(st.DuplicateHooks[0].Repos) != 1 || st.DuplicateHooks[0].Repos[0] != otherSettings {
		t.Fatalf("status after init --hooks user %+v %v", st.DuplicateHooks, err)
	}
}

func TestHooksInMatchesAnyEuthyneBinary(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		spec agentSpec
		body string
		want bool
	}{
		{claudeAgent, `{"hooks":{"Stop":[{"hooks":[{"command":"euthyne hook claude-code"}]}]}}`, true},
		{claudeAgent, absoluteUserHooks, true},
		{claudeAgent, `{"hooks":{"Stop":[{"hooks":[{"command":"/usr/local/bin/euthyne hook claude"}]}]}}`, true},
		{claudeAgent, `{"hooks":{"Stop":[{"hooks":[{"command":"noteuthyne hook claude-code"}]}]}}`, false},
		{claudeAgent, `{"hooks":{"Stop":[{"hooks":[{"command":"euthyne hook codex"}]}]}}`, false},
		{cursorAgent, `{"version":1,"hooks":{"stop":[{"command":"/opt/bin/euthyne hook cursor"}]}}`, true},
		{codexAgent, `not json`, false},
	} {
		path := filepath.Join(dir, "settings.json")
		if err := os.WriteFile(path, []byte(c.body), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := c.spec.hooksIn(path); got != c.want {
			t.Errorf("%s hooksIn(%s) = %v, want %v", c.spec.harness, c.body, got, c.want)
		}
	}
	if claudeAgent.hooksIn(filepath.Join(dir, "missing.json")) {
		t.Error("hooksIn found hooks in a missing file")
	}
}

func TestInitSkipsRepoHooksForAnyAgentWhoseUserFileRunsThem(t *testing.T) {
	m, cursorDir := cursorMachine(t)
	userHooks := filepath.Join(cursorDir, "hooks.json")
	if err := os.MkdirAll(cursorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userHooks, []byte(`{"version":1,"hooks":{"stop":[{"command":"/opt/bin/euthyne hook cursor"}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--hooks", "repo", "--agent", "cursor"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Cursor hooks already run from your user settings "+userHooks) {
		t.Fatalf("init --agent cursor --hooks repo: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if cursorAgent.hooksIn(filepath.Join(m.repo, ".cursor", "hooks.json")) {
		t.Fatal("init wrote repository Cursor hooks next to the user-level ones")
	}
}

func TestMissingHooksSeesAPartialInstall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(absoluteUserHooks), 0o644); err != nil {
		t.Fatal(err)
	}
	if !claudeAgent.missingHooks(path) {
		t.Fatal("a Stop-only install reads as complete")
	}
	if _, err := claudeAgent.installHooks(path, claudeAgent.defaultCommand()); err != nil {
		t.Fatal(err)
	}
	if claudeAgent.missingHooks(path) {
		t.Fatal("a repaired install still reads as partial")
	}
}
