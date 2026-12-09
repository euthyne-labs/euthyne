package otel

import (
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/receipt"
)

var markers = []string{"OTEL_MARKER_PROMPT", "OTEL_MARKER_TOOL_ARG", "OTEL_MARKER_EMAIL", "list the files", "iTerm.app", "4f0c2a7d"}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const testSecret = "5ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2"

func newReceiver(t *testing.T, known ...string) (*Receiver, *httptest.Server, *[]string) {
	t.Helper()
	var notified []string
	r := &Receiver{
		Store:   Store{Dir: t.TempDir()},
		Secret:  func() (string, error) { return testSecret, nil },
		Known:   func(s string) bool { return slices.Contains(known, s) },
		OnUsage: func(s string) { notified = append(notified, s) },
	}
	srv := httptest.NewServer(r.Handler())
	t.Cleanup(srv.Close)
	return r, srv, &notified
}

func post(t *testing.T, srv *httptest.Server, path, contentType string, body []byte, gz bool) int {
	t.Helper()
	return postAs(t, srv, "Bearer "+testSecret, path, contentType, body, gz)
}

func postAs(t *testing.T, srv *httptest.Server, auth, path, contentType string, body []byte, gz bool) int {
	t.Helper()
	if gz {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		body = buf.Bytes()
	}
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestLogsJoinOnSessionAndDedupeRetries(t *testing.T) {
	r, srv, notified := newReceiver(t, "otel-sess-1")
	if code := post(t, srv, "/v1/logs", "application/json", fixture(t, "claude-code-logs.json"), false); code != http.StatusOK {
		t.Fatalf("logs export answered %d", code)
	}
	if code := post(t, srv, "/v1/logs", "application/json; charset=utf-8", fixture(t, "claude-code-logs-retry.json"), true); code != http.StatusOK {
		t.Fatalf("gzip logs export answered %d", code)
	}
	total, models, source, err := r.Store.Effective("otel-sess-1")
	if err != nil {
		t.Fatal(err)
	}
	want := receipt.Counters{TokensIn: 1600, TokensOut: 410, TokensCacheRead: 15000, TokensCacheWrite: 800, CostMicros: 14845, Requests: 3, APIDurationMS: 3820}
	if total != want || source != SourceLogs {
		t.Fatalf("usage %+v from %s, want %+v", total, source, want)
	}
	if !slices.Equal(models, []string{"claude-sonnet-5", "claude-haiku-5"}) {
		t.Fatalf("models %q", models)
	}
	if !slices.Equal(*notified, []string{"otel-sess-1", "otel-sess-1"}) {
		t.Fatalf("notified %q", *notified)
	}
	if _, err := os.Stat(filepath.Join(r.Store.Dir, "someone-elses-session.json")); !os.IsNotExist(err) {
		t.Fatal("usage of a session this device never recorded was written")
	}
}

func TestMetricsFallbackWhenNoLogs(t *testing.T) {
	r, srv, _ := newReceiver(t, "otel-sess-2")
	for range 2 {
		if code := post(t, srv, "/v1/metrics", "application/json", fixture(t, "claude-code-metrics.json"), false); code != http.StatusOK {
			t.Fatalf("metrics export answered %d", code)
		}
	}
	total, _, source, err := r.Store.Effective("otel-sess-2")
	if err != nil {
		t.Fatal(err)
	}
	want := receipt.Counters{TokensIn: 3000, TokensOut: 720, TokensCacheRead: 30000, TokensCacheWrite: 1600, CostMicros: 25400}
	if total != want || source != SourceMetrics {
		t.Fatalf("delta metrics %+v from %s, want %+v", total, source, want)
	}
}

func TestCumulativeMetricsKeepTheLatestPoint(t *testing.T) {
	cumulative := bytes.ReplaceAll(fixture(t, "claude-code-metrics.json"), []byte(`"aggregationTemporality": 1`), []byte(`"aggregationTemporality": 2`))
	r, srv, _ := newReceiver(t, "otel-sess-2")
	post(t, srv, "/v1/metrics", "application/json", cumulative, false)
	post(t, srv, "/v1/metrics", "application/json", cumulative, false)
	total, _, _, err := r.Store.Effective("otel-sess-2")
	if err != nil {
		t.Fatal(err)
	}
	if total.TokensIn != 1500 || total.CostMicros != 12700 {
		t.Fatalf("cumulative points were summed: %+v", total)
	}
}

func TestOnlyAllowlistedAttributesReachDisk(t *testing.T) {
	r, srv, _ := newReceiver(t, "otel-sess-1", "otel-sess-2")
	post(t, srv, "/v1/logs", "application/json", fixture(t, "claude-code-logs.json"), false)
	post(t, srv, "/v1/metrics", "application/json", fixture(t, "claude-code-metrics.json"), false)
	post(t, srv, "/v1/traces", "application/json", []byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":"OTEL_MARKER_PROMPT"}]}]}]}`), false)
	entries, err := os.ReadDir(r.Store.Dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("usage files %v %v", entries, err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(r.Store.Dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range markers {
			if bytes.Contains(raw, []byte(m)) {
				t.Fatalf("%q reached %s", m, e.Name())
			}
		}
	}
}

func TestReceiverRefusesProtobufAndGarbage(t *testing.T) {
	_, srv, _ := newReceiver(t, "otel-sess-1")
	if code := post(t, srv, "/v1/logs", "application/x-protobuf", []byte{0x0a, 0x00}, false); code != http.StatusUnsupportedMediaType {
		t.Fatalf("protobuf export answered %d", code)
	}
	if code := post(t, srv, "/v1/logs", "application/json", []byte("{nope"), false); code != http.StatusBadRequest {
		t.Fatalf("garbage answered %d", code)
	}
}

func TestEnsureRunningSpawnsOnlyWhenTheLockIsFree(t *testing.T) {
	home := t.TempDir()
	spawned := 0
	spawn := func() error { spawned++; return nil }
	now := time.Now()
	if ok, err := EnsureRunning(home, now, spawn); err != nil || !ok || spawned != 1 {
		t.Fatalf("free lock: spawned %d ok %v err %v", spawned, ok, err)
	}
	unlock, held, err := TryLock(filepath.Join(home, LockFile))
	if err != nil || !held {
		t.Fatalf("lock: %v %v", held, err)
	}
	if ok, err := EnsureRunning(home, now, spawn); err != nil || ok || spawned != 1 {
		t.Fatalf("held lock still spawned: %d %v %v", spawned, ok, err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, FailedMarker), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := EnsureRunning(home, now, spawn); ok || spawned != 1 {
		t.Fatal("respawned right after the receiver failed to start")
	}
	if ok, _ := EnsureRunning(home, now.Add(retryAfter+time.Second), spawn); !ok || spawned != 2 {
		t.Fatal("never retried after the backoff")
	}
}

func TestReceiverRequiresTheInstallSecret(t *testing.T) {
	secret := testSecret
	r, srv, _ := newReceiver(t, "otel-sess-1")
	r.Secret = func() (string, error) { return secret, nil }
	logs := fixture(t, "claude-code-logs.json")
	for name, auth := range map[string]string{"none": "", "wrong": "Bearer " + strings.Repeat("0", 64), "not bearer": testSecret} {
		if code := postAs(t, srv, auth, "/v1/logs", "application/json", logs, false); code != http.StatusUnauthorized {
			t.Fatalf("%s: answered %d", name, code)
		}
	}
	if total, _, _, _ := r.Store.Effective("otel-sess-1"); !total.IsZero() {
		t.Fatal("an unauthenticated export was joined")
	}
	secret = strings.Repeat("ab", 32)
	if code := post(t, srv, "/v1/logs", "application/json", logs, false); code != http.StatusUnauthorized {
		t.Fatalf("the rotated-out secret still works: %d", code)
	}
	if code := postAs(t, srv, "Bearer "+secret, "/v1/logs", "application/json", logs, false); code != http.StatusOK {
		t.Fatalf("the rotated secret is refused: %d", code)
	}
	r.Secret = func() (string, error) { return "", os.ErrNotExist }
	if code := postAs(t, srv, "Bearer ", "/v1/logs", "application/json", logs, false); code != http.StatusUnauthorized {
		t.Fatalf("a receiver without a secret accepted an export: %d", code)
	}
}

func TestReceiverCapsTheBody(t *testing.T) {
	_, srv, _ := newReceiver(t, "otel-sess-1")
	if code := post(t, srv, "/v1/logs", "application/json", bytes.Repeat([]byte(" "), maxBodyBytes+1), false); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body answered %d", code)
	}
}

func TestIsOursProvesTheSecretWithoutSendingIt(t *testing.T) {
	_, srv, _ := newReceiver(t)
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	if !IsOurs(context.Background(), port, testSecret) {
		t.Fatal("our receiver was not recognised")
	}
	if IsOurs(context.Background(), port, strings.Repeat("cd", 32)) {
		t.Fatal("a receiver with another secret was taken for ours")
	}
	var seen []string
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"proof":"00"}`))
	}))
	defer foreign.Close()
	if IsOurs(context.Background(), foreign.Listener.Addr().(*net.TCPAddr).Port, testSecret) {
		t.Fatal("a foreign listener was taken for ours")
	}
	if len(seen) != 1 || seen[0] != "" {
		t.Fatalf("the probe sent credentials to a foreign listener: %q", seen)
	}
	if Addr(DefaultPort) != "127.0.0.1:47318" {
		t.Fatalf("receiver address %s is not loopback", Addr(DefaultPort))
	}
}

func TestSecretFileIsPrivate(t *testing.T) {
	home := t.TempDir()
	secret, err := NewSecret()
	if err != nil || len(secret) != 64 {
		t.Fatalf("secret %q %v", secret, err)
	}
	if err := WriteSecret(home, secret); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(home, SecretFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode %v %v", info.Mode().Perm(), err)
	}
	if got, err := ReadSecret(home); err != nil || got != secret {
		t.Fatalf("read back %q %v", got, err)
	}
	if err := os.Chmod(filepath.Join(home, SecretFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(home); err == nil {
		t.Fatal("a world-readable secret was accepted")
	}
}
