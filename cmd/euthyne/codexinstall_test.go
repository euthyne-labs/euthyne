package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
)

func codexMachine(t *testing.T) (enrolled, string) {
	t.Helper()
	codexHome, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", codexHome)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	return enrolledMachine(t, startFakeServer(t)), codexHome
}

func TestInitWritesNothingWhenACodexTargetIsBroken(t *testing.T) {
	m, codexHome := codexMachine(t)
	claudeSettings := filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "settings.json")
	before := "{\n  \"model\": \"opus\"\n}\n"
	if err := os.WriteFile(claudeSettings, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(codexHome, "hooks.json"), []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--no-otel", "--agent", "claude-code", "--agent", "codex", "--hooks", "user"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "not a JSON object") {
		t.Fatalf("init with a broken Codex hooks file: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(claudeSettings); string(b) != before {
		t.Fatalf("Claude Code user settings written before the Codex target failed:\n%s", b)
	}
	cfg, err := config.Load(m.home)
	if err != nil || cfg.UserHooks != nil {
		t.Fatalf("config after a failed init %+v %v", cfg.UserHooks, err)
	}
	backups, _ := filepath.Glob(filepath.Join(m.home, "backups", "*"))
	if len(backups) != 0 {
		t.Fatalf("orphan backups %v", backups)
	}
}

func TestCodexUserHooksFileInitCreatedGoesAway(t *testing.T) {
	m, codexHome := codexMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex", "--hooks", "user"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	hooksFile := filepath.Join(codexHome, "hooks.json")
	if _, err := os.Stat(hooksFile); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "codex", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(hooksFile); !os.IsNotExist(err) {
		t.Fatalf("the hooks file init created is still there: %v", err)
	}
	if info, err := os.Stat(codexHome); err != nil || !info.IsDir() {
		t.Fatalf("CODEX_HOME, which existed before init, was removed: %v", err)
	}
}

func TestCodexUserHooksRestoreAMinifiedFileByteForByte(t *testing.T) {
	m, codexHome := codexMachine(t)
	hooksFile := filepath.Join(codexHome, "hooks.json")
	original := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"notify-send done"}]}]}}`
	if err := os.WriteFile(hooksFile, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex", "--hooks", "user"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "comes back on uninstall") {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "codex", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(hooksFile); string(b) != original {
		t.Fatalf("hooks file after uninstall:\n%s\nwant:\n%s", b, original)
	}
	if info, _ := os.Stat(hooksFile); info.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}

func TestCodexRefusesATrackedRepositoryHooksFile(t *testing.T) {
	m, _ := codexMachine(t)
	shared := filepath.Join(m.repo, ".codex", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(shared), 0o755); err != nil {
		t.Fatal(err)
	}
	team := "{\n  \"hooks\": {}\n}\n"
	if err := os.WriteFile(shared, []byte(team), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, m.repo, "add", ".codex/hooks.json")
	gitRun(t, m.repo, "commit", "-q", "-m", "team hooks")
	res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex"}, m.global...)...)
	if res.code == 0 || !strings.Contains(res.stderr, "--hooks user") {
		t.Fatalf("init into a tracked hooks file: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(shared); string(b) != team {
		t.Fatalf("the shared hooks file changed:\n%s", b)
	}
}

func TestCodexUninstallKeepsExcludeLinesItDidNotWrite(t *testing.T) {
	m, _ := codexMachine(t)
	exclude := filepath.Join(m.repo, ".git", "info", "exclude")
	if err := excludeFromGit(exclude, ".codex/hooks.json"); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "codex", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(exclude); !strings.Contains(string(b), ".codex/hooks.json") {
		t.Fatalf("uninstall removed an exclude line the user wrote:\n%s", b)
	}
}

func TestCodexAcceptanceFollowsTheConsentVersion(t *testing.T) {
	m, codexHome := codexMachine(t)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--agent", "codex"}, m.global...)...); res.code != 0 {
		t.Fatalf("init: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if res := euthyne(t, codexPayload(t, "01-session-start.json", m.repo, codexHome), append([]string{"hook", "codex"}, m.global...)...); res.code != 0 {
		t.Fatalf("hook: %d %s", res.code, res.stderr)
	}
	if _, err := os.Stat(seenPath(m.home, harnessCodex)); err != nil {
		t.Fatalf("no first-receipt marker: %v", err)
	}
	path := filepath.Join(m.home, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["agents"].([]any)[0].(map[string]any)["version"] = "2025-01-01"
	writeJSONFile(t, path, cfg)
	if res := euthyne(t, codexPayload(t, "02-user-prompt-submit.json", m.repo, codexHome), append([]string{"hook", "codex"}, m.global...)...); res.code != 0 {
		t.Fatalf("hook: %d %s", res.code, res.stderr)
	}
	if spooled, _ := filepath.Glob(filepath.Join(m.home, "spool", "*", codexTestSession, "0*.json")); len(spooled) != 1 {
		t.Fatalf("recorded Codex under terms of another version: %v", spooled)
	}
	res := euthyne(t, "", append([]string{"init", "--accept-recording", "--agent", "codex"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Codex: Euthyne also records") {
		t.Fatalf("init after a new consent version: %d %s%s", res.code, res.stdout, res.stderr)
	}
	after, err := config.Load(m.home)
	if err != nil || !after.AgentAccepted(harnessCodex) {
		t.Fatalf("Codex not accepted again: %+v %v", after.Agents, err)
	}
	if a, _ := after.Agent(harnessCodex); len(a.Created) == 0 {
		t.Fatalf("accepting again dropped what init created: %+v", a)
	}

	if res := euthyne(t, "", append([]string{"uninstall", "--agent", "codex", "--yes"}, m.global...)...); res.code != 0 {
		t.Fatalf("uninstall: %d %s%s", res.code, res.stdout, res.stderr)
	}
	if _, err := os.Stat(seenPath(m.home, harnessCodex)); !os.IsNotExist(err) {
		t.Fatalf("first-receipt marker survived uninstall --agent codex: %v", err)
	}
}
