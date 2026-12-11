package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/otel"
)

const testReceiverSecret = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func TestOTelLinesRoundTripByteForByte(t *testing.T) {
	backups := filepath.Join(t.TempDir(), "backups")
	cases := map[string]string{
		"two spaces with env": "{\n  \"env\": {\n    \"ANTHROPIC_API_KEY\": \"sk-MARKER\"\n  },\n  \"model\": \"opus\"\n}\n",
		"four spaces, no env": "{\n    \"model\": \"opus\",\n    \"permissions\": {\"allow\": [\"Bash(ls)\"]}\n}\n",
		"compact":             `{"env":{"A":"1"},"hooks":{}}`,
		"empty env":           "{\n  \"env\": {}\n}\n",
		"empty object":        "{}\n",
		"escaped and unicode": "{\n  \"env\": {\n    \"X\": \"a\\\"b\\u00e9<&>\"\n  },\n  \"theme\": \"dark\"\n}\n",
		"no trailing newline": "{\"theme\":\"dark\"}",
		"crlf line endings":   "{\r\n  \"theme\": \"dark\"\r\n}\r\n",
		"crlf with env":       "{\r\n  \"env\": {\r\n    \"A\": \"1\"\r\n  }\r\n}",
	}
	for name, original := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "settings.json")
			if err := os.WriteFile(path, []byte(original), 0o644); err != nil {
				t.Fatal(err)
			}
			o, conflict, backup, err := installOTelLines(path, 47318, testReceiverSecret, backups, time.Now())
			if err != nil || conflict != "" {
				t.Fatalf("install: %v %s", err, conflict)
			}
			installed, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var parsed map[string]any
			if err := json.Unmarshal(installed, &parsed); err != nil {
				t.Fatalf("install produced invalid JSON: %v\n%s", err, installed)
			}
			env := parsed["env"].(map[string]any)
			if env["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"] != "http://127.0.0.1:47318/v1/logs" || env["OTEL_EXPORTER_OTLP_METRICS_HEADERS"] != "Authorization=Bearer "+testReceiverSecret {
				t.Fatalf("telemetry lines missing:\n%s", installed)
			}
			if b, err := os.ReadFile(backup); err != nil || string(b) != original || filepath.Dir(backup) != backups {
				t.Fatalf("backup %s does not hold the previous file: %v", backup, err)
			}
			if info, _ := os.Stat(backup); info.Mode().Perm() != 0o600 {
				t.Fatalf("backup mode %v", info.Mode().Perm())
			}
			if info, _ := os.Stat(backups); info.Mode().Perm() != 0o700 {
				t.Fatalf("backup dir mode %v", info.Mode().Perm())
			}
			if info, _ := os.Stat(path); info.Mode().Perm() != 0o644 {
				t.Fatalf("settings mode changed to %v", info.Mode().Perm())
			}
			if _, err := removeOTelLines(o, testReceiverSecret, backups, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(backup); !os.IsNotExist(err) {
				t.Fatal("the backup outlived a successful uninstall")
			}
			restored, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(restored) != original {
				t.Fatalf("uninstall did not restore the file:\n%q\nwant\n%q", restored, original)
			}
		})
	}
}

func TestOTelLinesInAFileInitCreated(t *testing.T) {
	backups := filepath.Join(t.TempDir(), "backups")
	path := filepath.Join(t.TempDir(), "claude", "settings.json")
	o, _, backup, err := installOTelLines(path, 50000, testReceiverSecret, backups, time.Now())
	if err != nil || backup != "" || !o.CreatedFile {
		t.Fatalf("install into a new file: %+v %q %v", o, backup, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("new settings file mode %v %v", info.Mode().Perm(), err)
	}
	if _, err := removeOTelLines(o, testReceiverSecret, backups, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the file init created was left behind empty")
	}
}

func TestOTelLinesKeepForeignTelemetryAndUserEdits(t *testing.T) {
	backups := filepath.Join(t.TempDir(), "backups")
	path := filepath.Join(t.TempDir(), "settings.json")
	foreign := "{\n  \"env\": {\n    \"OTEL_EXPORTER_OTLP_ENDPOINT\": \"https://collector.example.com\"\n  }\n}\n"
	if err := os.WriteFile(path, []byte(foreign), 0o644); err != nil {
		t.Fatal(err)
	}
	o, conflict, _, err := installOTelLines(path, 47318, testReceiverSecret, backups, time.Now())
	if err != nil || o != nil || !strings.Contains(conflict, "OTEL_EXPORTER_OTLP_ENDPOINT") || strings.Contains(conflict, "collector.example.com") {
		t.Fatalf("existing telemetry not kept: %+v %q %v", o, conflict, err)
	}
	if b, _ := os.ReadFile(path); string(b) != foreign {
		t.Fatal("a file with someone else's telemetry setup was modified")
	}

	if err := os.WriteFile(path, []byte("{\"theme\":\"dark\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, _, _, err = installOTelLines(path, 47318, testReceiverSecret, backups, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	raw = bytes.Replace(raw, []byte(`"OTEL_LOGS_EXPORT_INTERVAL": "2000"`), []byte(`"OTEL_LOGS_EXPORT_INTERVAL": "500"`), 1)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	kept, err := removeOTelLines(o, testReceiverSecret, backups, time.Now())
	if err != nil || len(kept) != 1 || kept[0] != "OTEL_LOGS_EXPORT_INTERVAL" {
		t.Fatalf("kept %v %v", kept, err)
	}
	var left struct {
		Theme string            `json:"theme"`
		Env   map[string]string `json:"env"`
	}
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &left); err != nil || left.Theme != "dark" || len(left.Env) != 1 || left.Env["OTEL_LOGS_EXPORT_INTERVAL"] != "500" {
		t.Fatalf("after uninstall %s %v", b, err)
	}
}

func TestRotateReplacesOnlyTheHeaderValues(t *testing.T) {
	backups := filepath.Join(t.TempDir(), "backups")
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte("{\n  \"model\": \"opus\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, _, _, err := installOTelLines(path, 47318, testReceiverSecret, backups, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	next := strings.Repeat("9f", 32)
	if _, err := rotateOTelSecret(o, next, backups, time.Now()); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != strings.ReplaceAll(string(before), testReceiverSecret, next) {
		t.Fatalf("rotation changed more than the header values:\n%s", after)
	}
}

func TestInitAsksBeforeAddingTelemetry(t *testing.T) {
	srv := startFakeServer(t)
	for name, tc := range map[string]struct {
		answers []string
		flags   []string
		added   bool
	}{
		"declined":     {[]string{"yes", "no", "no"}, nil, false},
		"accepted":     {[]string{"yes", "no", "yes"}, nil, true},
		"--no-otel":    {[]string{"yes", "no"}, []string{"--no-otel"}, false},
		"--yes prints": {nil, []string{"--yes", "--accept-recording"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			claudeDir := t.TempDir()
			t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
			repo := newSliceRepo(t)
			home := t.TempDir()
			token := srv.token(t, "")
			t.Chdir(repo)
			args := append([]string{"init", "--server", srv.url, "--token", token, "--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}, tc.flags...)
			withTTY(t, tc.answers...)
			res := euthyne(t, "", args...)
			if res.code != 0 {
				t.Fatalf("init exited %d: %s%s", res.code, res.stdout, res.stderr)
			}
			shown := strings.Contains(res.stdout, otelPrompt)
			if shown == (name == "--no-otel") {
				t.Fatalf("telemetry prompt shown %v:\n%s", shown, res.stdout)
			}
			_, statErr := os.Stat(filepath.Join(claudeDir, "settings.json"))
			cfg, err := config.Load(home)
			if err != nil {
				t.Fatal(err)
			}
			if (statErr == nil) != tc.added || (cfg.OTel != nil) != tc.added {
				t.Fatalf("user settings written %v, otel %+v, want %v", statErr == nil, cfg.OTel, tc.added)
			}
		})
	}
}

func TestUninstallRemovesExactlyWhatInitWrote(t *testing.T) {
	claudeDir := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	original := "{\n  \"env\": {\n    \"KEEP\": \"MARKER_KEEP\"\n  },\n  \"hooks\": {}\n}\n"
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	localOriginal := "{\n  \"permissions\": {\n    \"allow\": [\n      \"Bash(ls)\"\n    ]\n  },\n  \"hooks\": {\n    \"Stop\": [\n      {\n        \"hooks\": [\n          {\n            \"command\": \"say done\",\n            \"type\": \"command\"\n          }\n        ]\n      }\n    ]\n  }\n}\n"
	local := filepath.Join(m.repo, ".claude", "settings.local.json")
	if err := os.WriteFile(local, []byte(localOriginal), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, "", append([]string{"init"}, m.global...)...); res.code != 0 {
		t.Fatalf("re-init: %s%s", res.stdout, res.stderr)
	}
	if b, _ := os.ReadFile(local); strings.Count(string(b), "euthyne hook claude-code") != len(hookEvents) {
		t.Fatalf("hooks not installed next to the user's own:\n%s", b)
	}
	withTTY(t, "no")
	res := euthyne(t, "", append([]string{"uninstall"}, m.global...)...)
	if res.code == 0 {
		t.Fatal("uninstall ran without confirmation")
	}
	if res := euthyne(t, "", append([]string{"uninstall"}, m.global...)...); res.code == 0 || !strings.Contains(res.stderr, "--yes") {
		t.Fatal("uninstall without a terminal did not ask for --yes")
	}
	res = euthyne(t, "", append([]string{"uninstall", "--yes"}, m.global...)...)
	t.Logf("$ euthyne uninstall --yes\n%s%s", res.stdout, res.stderr)
	if res.code != 0 {
		t.Fatalf("uninstall exited %d", res.code)
	}
	if b, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json")); string(b) != original {
		t.Fatalf("user settings not restored:\n%s", b)
	}
	var local2 map[string]any
	b, _ := os.ReadFile(local)
	if err := json.Unmarshal(b, &local2); err != nil || strings.Contains(string(b), "euthyne") || !strings.Contains(string(b), "say done") || !strings.Contains(string(b), "Bash(ls)") {
		t.Fatalf("local settings after uninstall:\n%s", b)
	}
	exclude, _ := os.ReadFile(filepath.Join(m.repo, ".git", "info", "exclude"))
	if strings.Contains(string(exclude), ".claude/settings.local.json") {
		t.Fatal("exclude line left behind")
	}
	cfg, err := config.Load(m.home)
	if err != nil || cfg.OTel != nil || len(cfg.Repos) != 0 || !cfg.Consented() {
		t.Fatalf("config after uninstall %+v %v", cfg, err)
	}
	if strings.Contains(res.stdout, "MARKER_KEEP") {
		t.Fatal("uninstall printed an env value")
	}
}

func TestReceiverProcessIsLoopbackAndAuthenticated(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	cfg, err := config.Load(m.home)
	if err != nil || cfg.OTel == nil {
		t.Fatalf("otel not set up: %+v %v", cfg.OTel, err)
	}
	secret, err := otel.ReadSecret(m.home)
	if err != nil {
		t.Fatal(err)
	}
	port, stop := startReceiver(t, m.home, secret)
	defer stop()
	if code := exportTo(t, "http://"+otel.Addr(port), "", []byte(`{}`)); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated export answered %d", code)
	}
	if code := exportTo(t, "http://"+otel.Addr(port), secret, []byte(`{"resourceLogs":[]}`)); code != http.StatusOK {
		t.Fatalf("authenticated export answered %d", code)
	}
	if got, note := chooseOTelPort(context.Background(), port, secret); got != port || note != "" {
		t.Fatalf("our own receiver's port was not kept: %d %q", got, note)
	}
	if got, note := chooseOTelPort(context.Background(), port, strings.Repeat("ee", 32)); got == port || !strings.Contains(note, "held by another program") {
		t.Fatalf("a port held by a receiver with another secret was kept: %d %q", got, note)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		ip, _, err := net.ParseCIDR(a.String())
		if err != nil || ip.IsLoopback() || ip.To4() == nil {
			continue
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)), 300*time.Millisecond)
		if err == nil {
			conn.Close()
			t.Fatalf("the receiver answers on %s", ip)
		}
	}
}

func startReceiver(t *testing.T, home, secret string) (int, func()) {
	t.Helper()
	for range 3 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- runReceiver(ctx, home, port, time.Hour) }()
		deadline := time.Now().Add(20 * time.Second)
		for {
			if otel.IsOurs(context.Background(), port, secret) {
				return port, func() {
					cancel()
					if err := <-done; err != nil {
						t.Error(err)
					}
				}
			}
			select {
			case err := <-done:
				cancel()
				t.Logf("receiver on %d stopped early: %v", port, err)
			case <-time.After(20 * time.Millisecond):
				if time.Now().Before(deadline) {
					continue
				}
				cancel()
				t.Fatal("the receiver never proved it holds the secret")
			}
			break
		}
	}
	t.Fatal("the receiver could not start")
	return 0, nil
}
