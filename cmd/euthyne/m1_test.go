package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var spawned atomic.Int32

var syncSpawned atomic.Int32

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "euthyne-claude-config-*")
	if err != nil {
		panic(err)
	}
	os.Setenv("CLAUDE_CONFIG_DIR", dir)
	os.Unsetenv("CLAUDE_PROJECT_DIR")
	os.Unsetenv("EUTHYNE_ENROL_TOKEN")
	os.Unsetenv("EUTHYNE_APP_URL")
	spawnReceiver = func(string, int) error { spawned.Add(1); return nil }
	spawnSync = func(string, string) error { syncSpawned.Add(1); return nil }
	openTTY = func() (io.ReadWriteCloser, error) { return nil, os.ErrNotExist }
	openBrowser = func(string) error { return nil }
	loginSleep = func(context.Context, time.Duration) error { return nil }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func hookPayload(t *testing.T, fields map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestInitWithoutAcceptanceRecordsNothing(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.vkey}
	token := srv.token(t, "")
	t.Chdir(repo)
	for name, tc := range map[string]struct {
		answers []string
		flags   []string
		want    string
	}{
		"declined on the terminal": {[]string{"no"}, nil, "not accepted"},
		"no terminal":              {nil, nil, "--accept-recording"},
		"--yes is not consent":     {nil, []string{"--yes"}, "--yes does not accept them"},
	} {
		t.Run(name, func(t *testing.T) {
			withTTY(t, tc.answers...)
			res := euthyne(t, token+"\n", append(append([]string{"init", "--server", srv.url, "--token-stdin"}, tc.flags...), global...)...)
			if res.code == 0 || !strings.Contains(res.stdout, "Consent text version") || !strings.Contains(res.stderr, tc.want) {
				t.Fatalf("exit %d %s%s", res.code, res.stdout, res.stderr)
			}
			if _, err := os.Stat(filepath.Join(repo, ".claude", "settings.local.json")); !os.IsNotExist(err) {
				t.Fatal("hooks installed without acceptance")
			}
		})
	}
	res := euthyne(t, hookPayload(t, map[string]any{"session_id": "s1", "cwd": repo, "hook_event_name": "SessionStart"}), append([]string{"hook", "claude-code"}, global...)...)
	if res.code != 0 || res.stdout != "" || res.stderr != "" {
		t.Fatalf("hook without consent: exit %d %q %q", res.code, res.stdout, res.stderr)
	}
	entries, _ := filepath.Glob(filepath.Join(home, "*"))
	for _, e := range entries {
		if strings.Contains(e, "spool") || strings.Contains(e, "mandates") || strings.Contains(e, "sessions") || strings.HasSuffix(e, "config.json") {
			t.Fatalf("%s written without acceptance", e)
		}
	}

	withTTY(t, "yes", "no")
	res = euthyne(t, token+"\n", append([]string{"init", "--server", srv.url, "--token-stdin"}, global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Recording accepted") {
		t.Fatalf("init with acceptance typed on the terminal: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	cfg, err := os.ReadFile(filepath.Join(home, "config.json"))
	if err != nil || !strings.Contains(string(cfg), `"version": "2026-10-12"`) {
		t.Fatalf("consent not recorded: %s %v", cfg, err)
	}
	found := false
	for _, body := range srv.recorder.bodies {
		found = found || bytes.Contains(body, []byte(`"consent":{"text_version":"2026-10-12","surface":"cli"`))
	}
	if !found {
		t.Fatal("consent not sent at enrolment")
	}
}

func TestHookSignsWhenTheReceiverCannotStart(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	failing := spawnReceiver
	spawnReceiver = func(string, int) error { return os.ErrPermission }
	defer func() { spawnReceiver = failing }()
	raw := hookPayload(t, map[string]any{"session_id": "s-down", "cwd": m.repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "permission_mode": "default"})
	if res := euthyne(t, raw, append([]string{"hook", "claude-code"}, m.global...)...); res.code != 0 {
		t.Fatalf("hook with the receiver down exited %d: %s", res.code, res.stderr)
	}
	pending, err := filepath.Glob(filepath.Join(m.home, "spool", "*", "s-down", "0*.json"))
	if err != nil || len(pending) != 1 {
		t.Fatalf("no receipt signed with the receiver down: %v %v", pending, err)
	}
}

func exportTo(t *testing.T, url, secret string, body []byte) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/v1/logs", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

type fakeTTY struct {
	io.Reader
	io.Writer
}

func (fakeTTY) Close() error { return nil }

func withTTY(t *testing.T, answers ...string) {
	t.Helper()
	previous := openTTY
	var mu sync.Mutex
	openTTY = func() (io.ReadWriteCloser, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(answers) == 0 {
			return nil, os.ErrNotExist
		}
		next := answers[0]
		answers = answers[1:]
		return fakeTTY{Reader: strings.NewReader(next + "\n"), Writer: io.Discard}, nil
	}
	t.Cleanup(func() { openTTY = previous })
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestInitRecordsNewConsentForAnEnrolledDevice(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	m := enrolledMachine(t, srv)
	path := filepath.Join(m.home, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["consent"].(map[string]any)["version"] = "2025-01-01"
	writeJSONFile(t, path, cfg)
	before := len(srv.recorder.bodies)

	res := euthyne(t, "", append([]string{"init", "--accept-recording"}, m.global...)...)
	if res.code != 0 || !strings.Contains(res.stdout, "Consent text version") {
		t.Fatalf("init after a new consent text: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
	posted := false
	for _, body := range srv.recorder.bodies[before:] {
		posted = posted || bytes.HasPrefix(body, []byte(`{"text_version":"2026-10-12","surface":"cli","accepted_at":"`))
	}
	if !posted {
		t.Fatal("the new consent was not sent to the server")
	}
	sent := len(srv.recorder.bodies)
	if again := euthyne(t, "", append([]string{"init"}, m.global...)...); again.code != 0 || len(srv.recorder.bodies) != sent {
		t.Fatalf("init with the consent already recorded: exit %d, %d requests %s%s", again.code, len(srv.recorder.bodies)-sent, again.stdout, again.stderr)
	}
}
