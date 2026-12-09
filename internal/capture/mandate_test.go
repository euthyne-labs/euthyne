package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
)

func writeSettings(t *testing.T, path string, v any) {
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

func record(t *testing.T, cfg Config, fields map[string]any) (receipt.Action, Recorded) {
	t.Helper()
	rec, err := Record(context.Background(), cfg, payload(t, fields))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	return st.Predicate, rec
}

func TestReceiptsCarryMandateAndCheck(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	writeSettings(t, filepath.Join(repo, ".claude", "settings.json"), map[string]any{
		"permissions": map[string]any{"allow": []string{"Bash(npm run test:*)"}, "deny": []string{"Read(./.env)"}},
		"env":         map[string]string{"SECRET_TOKEN": "MARKER_ENV_SECRET_5d1e"},
	})
	start, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "SessionStart", "source": "startup", "permission_mode": nil})
	if start.Mandate == nil || start.Mandate.Version != 1 || start.Check == nil || start.Check.Reason != mandate.ReasonNoAction {
		t.Fatalf("SessionStart mandate %+v check %+v", start.Mandate, start.Check)
	}
	if start.EventType != "session.start" || start.PermissionMode.Normalized != "unknown" {
		t.Fatalf("event type %q mode %+v", start.EventType, start.PermissionMode)
	}
	bash, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "npm run test"}, "tool_use_id": "toolu_b"})
	if bash.Mandate.Version != 2 || bash.PermissionMode.Raw != "default" || bash.PermissionMode.Normalized != "ask" {
		t.Fatalf("the first observed mode must issue version 2: %+v %+v", bash.Mandate, bash.PermissionMode)
	}
	if *bash.Check != (receipt.Check{Result: receipt.CheckIn, Rule: "Bash(npm run test:*)", Source: mandate.SourceRule}) || bash.Tool.Kind != "shell" {
		t.Fatalf("check %+v kind %q", bash.Check, bash.Tool.Kind)
	}
	env, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Read", "tool_input": map[string]any{"file_path": filepath.Join(repo, ".env")}, "tool_use_id": "toolu_r"})
	if env.Check.Result != receipt.CheckOut || env.Check.Rule != "Read(./.env)" || env.Mandate.Version != 2 {
		t.Fatalf("read of .env: %+v %+v", env.Check, env.Mandate)
	}
	edit, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "permission_mode": "acceptEdits", "tool_name": "Edit", "tool_input": map[string]any{"file_path": filepath.Join(repo, "README.md")}, "tool_use_id": "toolu_e"})
	if edit.Mandate.Version != 3 || edit.Check.Result != receipt.CheckIn || edit.Check.Source != mandate.SourceMode {
		t.Fatalf("mode switch: %+v %+v", edit.Mandate, edit.Check)
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", "sess-1")
	if err != nil || len(recs) != 3 {
		t.Fatalf("mandate records %d %v", len(recs), err)
	}
	for i, r := range recs {
		signed, err := mandate.Parse(r.Credential)
		if err != nil {
			t.Fatalf("v%d does not verify: %v", i+1, err)
		}
		if bytes.Contains(r.Credential, []byte("MARKER_ENV_SECRET_5d1e")) || bytes.Contains(r.Credential, []byte("SECRET_TOKEN")) {
			t.Fatal("the settings env block reached the mandate")
		}
		if i > 0 && *signed.Credential.CredentialSubject.Previous != recs[i-1].Digest {
			t.Fatalf("v%d previous does not chain", i+1)
		}
		if r.CreatedAt > start.Time && i == 0 {
			t.Fatal("mandate v1 was signed after the first receipt")
		}
	}
	signed, _ := mandate.Parse(recs[2].Credential)
	_, v := statementOf(t, filepath.Join(cfg.Home, "spool", "local", "sess-1", "0000000004.json"))
	if signed.Credential.Issuer != mandate.DIDKey(v.Key.Subkey) || signed.Credential.Session() != "sess-1" {
		t.Fatalf("mandate issuer %s is not the session key", signed.Credential.Issuer)
	}
	if signed.Credential.CredentialSubject.PermissionMode.Raw != "acceptEdits" || signed.Credential.CredentialSubject.Spend.Allowance != nil {
		t.Fatalf("v3 subject %+v", signed.Credential.CredentialSubject)
	}
}

func TestWebAndMCPFields(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	fetch, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "WebFetch", "tool_use_id": "toolu_w",
		"tool_input": map[string]any{"url": "https://Docs.Example.com./guide?token=MARKER_URL_9a", "prompt": "summarise"}})
	if fetch.Web == nil || fetch.Web.Kind != "fetch" || fetch.Web.Domain != "docs.example.com" || fetch.Tool.Kind != "web" {
		t.Fatalf("web %+v kind %q", fetch.Web, fetch.Tool.Kind)
	}
	search, rec := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "WebSearch", "tool_use_id": "toolu_s",
		"tool_input": map[string]any{"query": "MARKER_QUERY_3c rust async"}})
	st, _ := statementOf(t, rec.Path)
	if search.Web == nil || search.Web.Kind != "search" || search.Web.Domain != "" || !strings.Contains(strings.Join(subjectNames(st), ","), "web_query") {
		t.Fatalf("search web %+v subjects %v", search.Web, subjectNames(st))
	}
	q, _ := json.Marshal("MARKER_QUERY_3c rust async")
	if want := receipt.Commitment(commitmentSalt(t, cfg, search, "web_query"), q); st.Subject[len(st.Subject)-1].Digest["sha256"] != want {
		t.Fatal("web_query commitment does not reopen")
	}
	mcp, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "mcp__claude_ai_Gmail__search_threads", "tool_use_id": "toolu_m", "tool_input": map[string]any{"q": "x"}})
	if mcp.Tool.Kind != "mcp" || mcp.Tool.MCP == nil || mcp.Tool.MCP.Server != "claude_ai_Gmail" || mcp.Tool.MCP.Tool != "search_threads" {
		t.Fatalf("mcp tool %+v", mcp.Tool)
	}
	failed, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "toolu_f", "tool_input": map[string]any{"command": "sleep 9"}, "error": "aborted", "is_interrupt": true})
	if failed.Tool.Outcome != receipt.OutcomeInterrupted || failed.EventType != "tool.fail" {
		t.Fatalf("interrupt: %+v %q", failed.Tool, failed.EventType)
	}
	for _, path := range spoolFiles(t, cfg) {
		raw := plaintext(t, path)
		for _, m := range []string{"MARKER_URL_9a", "MARKER_QUERY_3c", "summarise"} {
			if bytes.Contains(raw, []byte(m)) {
				t.Fatalf("%s reached %s", m, path)
			}
		}
	}
}

func spoolFiles(t *testing.T, cfg Config) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(cfg.Home, "spool", "*", "*", "0*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return paths
}

func plaintext(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, path)
	decoded, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, decoded...)
}

func otelFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "otel", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestUsageJoinsReceiptsAndNoPromptReachesTheSpool(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	cfg.Trusted.OTel = &config.OTel{Port: otel.DefaultPort}
	session := map[string]any{"session_id": "otel-sess-1", "cwd": repo}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range session {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	record(t, cfg, with(map[string]any{"hook_event_name": "SessionStart"}))
	srv := usageReceiver(t, cfg)
	exportLogs(t, srv, otelFixture(t, "claude-code-logs.json"))

	prompt, _ := record(t, cfg, with(map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": "list the files"}))
	if prompt.Usage == nil || prompt.Usage.TokensIn != 1500 || prompt.Usage.TokensOut != 360 || prompt.Usage.Requests != 2 || prompt.Usage.Source != otel.SourceLogs {
		t.Fatalf("usage delta %+v", prompt.Usage)
	}
	if prompt.Usage.CostUSD != 0.012745 || prompt.Usage.Totals.APIDurationMS != 2920 {
		t.Fatalf("cost %v duration %v", prompt.Usage.CostUSD, prompt.Usage.Totals.APIDurationMS)
	}
	stop, _ := record(t, cfg, with(map[string]any{"hook_event_name": "Stop"}))
	if stop.Usage != nil {
		t.Fatalf("usage counted twice: %+v", stop.Usage)
	}
	end, endRec := record(t, cfg, with(map[string]any{"hook_event_name": "SessionEnd", "reason": "other"}))
	if end.EventType != "session.end" {
		t.Fatalf("event type %q", end.EventType)
	}
	if _, ended := cfg.sessions().Ended("otel-sess-1"); !ended || !cfg.sessions().Exists("otel-sess-1") {
		t.Fatal("the session key must outlive SessionEnd briefly while usage may still arrive")
	}
	if _, signed, err := RecordUsage(cfg, "otel-sess-1"); err != nil || signed {
		t.Fatalf("summary without new usage: %v %v", signed, err)
	}
	exportLogs(t, srv, otelFixture(t, "claude-code-logs-retry.json"))
	rec, signed, err := RecordUsage(cfg, "otel-sess-1")
	if err != nil || !signed {
		t.Fatalf("late usage not signed: %v %v", signed, err)
	}
	st, _ := statementOf(t, rec.Path)
	late := st.Predicate
	if late.Event != eventUsageSummary || late.EventType != "model.usage" || late.Usage.TokensIn != 100 || late.Usage.Totals.TokensIn != 1600 || late.Session.Prev != endRec.Digest.String() || late.Session.Seq != end.Session.Seq+1 {
		t.Fatalf("summary %+v usage %+v", late.Session, late.Usage)
	}
	if late.Mandate == nil || late.Mandate.Digest != end.Mandate.Digest {
		t.Fatal("summary does not cite the mandate in force")
	}

	if err := cfg.sessions().SweepExpired(time.Now().Add(3 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if cfg.sessions().Exists("otel-sess-1") {
		t.Fatal("session key survived the grace period after SessionEnd")
	}

	for _, path := range spoolFiles(t, cfg) {
		raw := plaintext(t, path)
		for _, m := range []string{"OTEL_MARKER_PROMPT", "OTEL_MARKER_TOOL_ARG", "OTEL_MARKER_EMAIL", "list the files", "iTerm.app"} {
			if bytes.Contains(raw, []byte(m)) {
				t.Fatalf("%q reached the spool in %s", m, path)
			}
		}
	}
	entries, err := spool.Spool{Home: cfg.Home}.Pending()
	if err != nil || len(entries) != 5 {
		t.Fatalf("pending %d %v", len(entries), err)
	}
}

const receiverSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func usageReceiver(t *testing.T, cfg Config) *httptest.Server {
	t.Helper()
	recv := &otel.Receiver{Store: cfg.usage(), Known: cfg.sessions().RecordsUsage, Secret: func() (string, error) { return receiverSecret, nil }}
	srv := httptest.NewServer(recv.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func exportLogs(t *testing.T, srv *httptest.Server, body []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/logs", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+receiverSecret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("export: %v %v", resp, err)
	}
	resp.Body.Close()
}

func TestUsageOfSessionsOutsideEnrolledReposIsDropped(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := testConfig(t, enrolled)
	cfg.Trusted.OTel = &config.OTel{Port: otel.DefaultPort}
	start := payload(t, map[string]any{"session_id": "otel-sess-1", "cwd": other, "hook_event_name": "SessionStart"})
	if _, err := Record(context.Background(), cfg, start); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("session in a repository that was never enrolled: %v", err)
	}
	srv := usageReceiver(t, cfg)
	exportLogs(t, srv, otelFixture(t, "claude-code-logs.json"))
	if _, err := os.Stat(filepath.Join(cfg.Home, "usage", "otel-sess-1.json")); !os.IsNotExist(err) {
		t.Fatal("usage of a session in a repository that was never enrolled was kept")
	}
	record(t, cfg, map[string]any{"session_id": "otel-sess-1", "cwd": enrolled, "hook_event_name": "UserPromptSubmit", "prompt": "y"})
	exportLogs(t, srv, otelFixture(t, "claude-code-logs.json"))
	stop, _ := record(t, cfg, map[string]any{"session_id": "otel-sess-1", "cwd": enrolled, "hook_event_name": "Stop"})
	if stop.Usage == nil || stop.Usage.TokensIn != 1500 {
		t.Fatalf("usage not joined once the session worked in an enrolled repository: %+v", stop.Usage)
	}
}
