package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
)

func TestInitInstallsHooksForEveryProject(t *testing.T) {
	claudeDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	userSettings := filepath.Join(claudeDir, "settings.json")
	original := "{\n  \"model\": \"opus\",\n  \"hooks\": {\n    \"Stop\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"other-tool notify\"\n          }\n        ]\n      }\n    ]\n  }\n}\n"
	if err := os.WriteFile(userSettings, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)

	res := euthyne(t, "", append([]string{"init", "--json", "--yes", "--accept-recording", "--no-otel", "--hooks", "user", "--enrol", "GitHub.com/Euthyne-Labs/*", "--server", srv.url, "--token", token}, global...)...)
	if res.code != 0 {
		t.Fatalf("init --hooks user: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	var out initJSON
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("init --json %q: %v", res.stdout, err)
	}
	if out.HookSettings != userSettings || !slices.Equal(out.RemotePatterns, []string{"github.com/euthyne-labs/*"}) {
		t.Fatalf("init result %+v", out)
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "settings.local.json")); !os.IsNotExist(err) {
		t.Fatalf("repository hooks written with --hooks user: %v", err)
	}
	settings, err := readObject(userSettings)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := settings.get("hooks")
	hooks, err := parseObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range hookEvents {
		groups, _ := hooks.get(event)
		values, err := arrayValues(groups)
		if err != nil || !hasEuthyneHook(values) {
			t.Fatalf("no Euthyne hook for %s in the user settings", event)
		}
	}
	after, _ := os.ReadFile(userSettings)
	if !strings.Contains(string(after), "other-tool notify") || !strings.Contains(string(after), `"model": "opus"`) {
		t.Fatalf("init dropped existing user settings:\n%s", after)
	}
	cfg, err := config.Load(home)
	if err != nil || cfg.UserHooks == nil || cfg.UserHooks.Settings != userSettings || len(cfg.UserHooks.Backups) != 1 {
		t.Fatalf("config after init %+v %v", cfg.UserHooks, err)
	}
	if b, err := os.ReadFile(cfg.UserHooks.Backups[0]); err != nil || string(b) != original {
		t.Fatalf("backup %q %v", b, err)
	}

	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--server", srv.url}, global...)...); res.code != 0 {
		t.Fatalf("second init: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if again, _ := config.Load(home); again.UserHooks == nil || len(again.UserHooks.Backups) != 1 || len(again.RemotePatterns) != 1 {
		t.Fatalf("second init changed the user-level setup: %+v %v", again.UserHooks, again.RemotePatterns)
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "settings.local.json")); !os.IsNotExist(err) {
		t.Fatalf("second init wrote repository hooks next to the user-level ones: %v", err)
	}

	res = euthyne(t, "", append([]string{"uninstall", "--yes"}, global...)...)
	if res.code != 0 || !strings.Contains(res.stdout+res.stderr, "stays recorded") {
		t.Fatalf("uninstall in a repository a pattern covers: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if mid, _ := config.Load(home); len(mid.Repos) != 0 || len(mid.RemotePatterns) != 1 || mid.UserHooks == nil {
		t.Fatalf("config after uninstalling the repository %+v %v %+v", mid.Repos, mid.RemotePatterns, mid.UserHooks)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--enrol", "GitHub.com/euthyne-labs/*", "--yes"}, global...)...); res.code != 0 {
		t.Fatalf("uninstall --enrol: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(userSettings); string(b) != original {
		t.Fatalf("user settings after the last pattern went:\n%s\nwant:\n%s", b, original)
	}
	if _, err := os.Stat(cfg.UserHooks.Backups[0]); !os.IsNotExist(err) {
		t.Fatalf("backup left after uninstall: %v", err)
	}
	if final, _ := config.Load(home); final.UserHooks != nil || len(final.RemotePatterns) != 0 || !final.Consented() {
		t.Fatalf("config after uninstall %+v %v", final.UserHooks, final.RemotePatterns)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--all", "--yes"}, global...)...); res.code != 0 {
		t.Fatalf("uninstall --all: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
}

func TestUserHooksKeepSymlinksPermissionsAndFlagReformatting(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dotfiles := filepath.Join(dir, "dotfiles", "settings.json")
	link := filepath.Join(dir, "claude", "settings.json")
	for _, d := range []string{filepath.Dir(dotfiles), filepath.Dir(link)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(dotfiles, []byte("{\n  \"model\": \"opus\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dotfiles, link); err != nil {
		t.Fatal(err)
	}
	target, err := settingsTarget(link)
	if err != nil || target != dotfiles {
		t.Fatalf("settingsTarget = %q %v, want %q", target, err, dotfiles)
	}
	if _, _, reformatted, err := installUserHooks(target, hookCommand, filepath.Join(dir, "backups"), time.Now()); err != nil || reformatted {
		t.Fatalf("install through a symlink: reformatted %v %v", reformatted, err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the settings symlink was replaced: %v %v", info, err)
	}
	if b, _ := os.ReadFile(link); !strings.Contains(string(b), hookCommand) {
		t.Fatalf("hooks not written through the symlink:\n%s", b)
	}

	fresh := filepath.Join(dir, "fresh", "settings.json")
	if _, _, _, err := installUserHooks(fresh, hookCommand, filepath.Join(dir, "backups"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(fresh); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("new user settings mode %v %v, want 0600", info.Mode().Perm(), err)
	}

	custom := filepath.Join(dir, "custom.json")
	if err := os.WriteFile(custom, []byte("{\n    \"model\": \"opus\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, backup, reformatted, err := installUserHooks(custom, hookCommand, filepath.Join(dir, "backups"), time.Now()); err != nil || !reformatted || backup == "" {
		t.Fatalf("4-space settings: reformatted %v backup %q %v", reformatted, backup, err)
	}
}

func TestInitRejectsABadRemotePattern(t *testing.T) {
	repo := newSliceRepo(t)
	t.Chdir(repo)
	res := euthyne(t, "", "init", "--yes", "--accept-recording", "--home", t.TempDir(), "--keystore", keystoreFile, "--enrol", "https://github.com/acme/*", "--token", "eut_enr_x")
	if res.code == 0 || !strings.Contains(res.stderr, "github.com/your-org/*") {
		t.Fatalf("init with a bad pattern: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
}
