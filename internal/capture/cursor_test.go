package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const cursorSession = "8f0c3e7a-5b1d-4c2e-9a6f-2d7b1e4c9a10"

func cursorTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "cursor-user")
	cfg.Harness = HarnessCursor
	cfg.Cursor = mandate.CursorPaths{Home: home, CursorDir: filepath.Join(home, ".cursor")}
	return cfg
}

func cursorFixture(t *testing.T, name, repo string, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cursor", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.NewReplacer("${REPO}", repo, "${CURSOR_DIR}", cfg.Cursor.CursorDir).Replace(string(raw)))
}

func withFields(t *testing.T, raw []byte, change func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCursorFixturesFollowTheDocumentedSchema(t *testing.T) {
	optional := []string{"model_id", "model_params"}
	common := []string{"conversation_id", "generation_id", "model", "hook_event_name", "cursor_version", "workspace_roots", "user_email", "transcript_path"}
	specific := map[string][]string{
		"sessionStart":       {"session_id", "is_background_agent", "composer_mode"},
		"beforeSubmitPrompt": {"prompt", "attachments"},
		"preToolUse":         {"tool_name", "tool_input", "tool_use_id", "cwd", "agent_message"},
		"postToolUse":        {"tool_name", "tool_input", "tool_output", "tool_use_id", "cwd", "duration"},
		"postToolUseFailure": {"tool_name", "tool_input", "tool_use_id", "cwd", "error_message", "failure_type", "duration", "is_interrupt"},
		"subagentStop":       {"subagent_type", "status", "task", "description", "summary", "duration_ms", "message_count", "tool_call_count", "loop_count", "modified_files", "agent_transcript_path"},
		"stop":               {"status", "loop_count"},
		"sessionEnd":         {"session_id", "reason", "duration_ms", "is_background_agent", "final_status"},
	}
	fixtures, err := filepath.Glob(filepath.Join("testdata", "cursor", "[0-9]*.json"))
	if err != nil || len(fixtures) != 10 {
		t.Fatalf("fixtures %v %v", fixtures, err)
	}
	installed := map[string]bool{}
	for _, f := range fixtures {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		event, _ := payload["hook_event_name"].(string)
		fields, ok := specific[event]
		if !ok {
			t.Fatalf("%s: event %q is not one Euthyne installs", f, event)
		}
		installed[event] = true
		required := append(slices.Clone(common), fields...)
		for _, field := range required {
			if _, ok := payload[field]; !ok {
				t.Errorf("%s lacks %s", filepath.Base(f), field)
			}
		}
		for field := range payload {
			if !slices.Contains(required, field) && !slices.Contains(optional, field) {
				t.Errorf("%s has %s, not in the Cursor hooks reference", filepath.Base(f), field)
			}
		}
		if _, mapped := cursorEventTypes[event]; !mapped {
			t.Errorf("%s: no event type for %s", filepath.Base(f), event)
		}
	}
	if len(installed) != len(specific) {
		t.Fatalf("fixtures cover %v", installed)
	}
}

func TestCursorRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/cursor-live.git")
	cfg := cursorTestConfig(t, repo)
	markers := []string{"run echo then add notes.txt", "hello-from-cursor", "written by the cursor agent", "dev@example.com", "README.md is at the root", "rejected by the user"}

	steps := []string{"01-session-start.json", "02-before-submit-prompt.json", "03-post-tool-use-shell.json", "04-post-tool-use-write.json", "05-post-tool-use-failure.json", "06-post-tool-use-mcp.json", "07-subagent-stop.json", "08-stop.json", "09-session-end.json"}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "tool.fail", "tool.post", "subagent.stop", "turn.end", "session.end"}
	var actions []receipt.Action
	var statements []receipt.Statement
	prev := ""
	for i, name := range steps {
		if name == "04-post-tool-use-write.json" {
			if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("written by the cursor agent\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		rec, err := Record(context.Background(), cfg, cursorFixture(t, name, repo, cfg))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if rec.Malformed != "" {
			t.Fatalf("%s recorded as malformed: %s", name, rec.Malformed)
		}
		st, v := statementOf(t, rec.Path)
		a := st.Predicate
		if a.Harness.Name != "cursor" || a.EventType != wantTypes[i] || a.Session.ID != cursorSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "claude-opus-4-7" || a.Model.Source != receipt.ModelSourceHook {
			t.Fatalf("%s: model %+v", name, a.Model)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/cursor-live.git" {
			t.Fatalf("%s: mandate %+v check %+v repo %+v", name, a.Mandate, a.Check, a.Repo)
		}
		if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable {
			t.Fatalf("%s: check %+v", name, a.Check)
		}
		if a.Usage != nil {
			t.Fatalf("%s: usage %+v", name, a.Usage)
		}
		for _, m := range markers {
			if bytes.Contains(plaintext(t, rec.Path), []byte(m)) {
				t.Fatalf("%q from %s reached the receipt", m, name)
			}
		}
		prev = v.Digest.String()
		actions = append(actions, a)
		statements = append(statements, st)
	}

	if got := strings.Join(subjectNames(statements[1]), ","); got != "hook_payload,prompt,attachments" {
		t.Fatalf("prompt subjects %s", got)
	}
	shell := actions[2]
	if shell.Tool == nil || shell.Tool.Name != "Shell" || shell.Tool.Kind != "shell" || shell.Tool.UseID != "toolu_shell_1" || shell.Tool.Outcome != receipt.OutcomeOK || shell.Tool.DurationMS == nil || *shell.Tool.DurationMS != 412 || shell.Tool.StartedAt == "" {
		t.Fatalf("shell tool %+v", shell.Tool)
	}
	if got := strings.Join(subjectNames(statements[2]), ","); got != "hook_payload,tool_input,tool_output" {
		t.Fatalf("shell subjects %s", got)
	}
	write := actions[3]
	wantFiles := []receipt.File{{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")}}
	if write.Tool == nil || write.Tool.Kind != "edit" || !slices.Equal(write.Files, wantFiles) {
		t.Fatalf("write tool %+v files %+v", write.Tool, write.Files)
	}
	if denied := actions[4]; denied.Tool == nil || denied.Tool.Outcome != receipt.OutcomeDenied || denied.Tool.Kind != "shell" {
		t.Fatalf("denied tool %+v", denied.Tool)
	}
	if mcp := actions[5]; mcp.Tool == nil || mcp.Tool.Kind != "mcp" || mcp.Tool.Name != "MCP:search_docs" || mcp.Tool.MCP != nil {
		t.Fatalf("mcp tool %+v", mcp.Tool)
	}
	sub := actions[6]
	if sub.Agent != nil || len(sub.Files) != 1 || sub.Files[0].Path != "README.md" {
		t.Fatalf("subagent stop agent %+v files %+v", sub.Agent, sub.Files)
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(cursorSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived sessionEnd: %v", err)
	}
}

func TestCursorWorkdirFallsBackToTheProject(t *testing.T) {
	repo := newRepo(t)
	cfg := cursorTestConfig(t, repo)
	raw := withFields(t, cursorFixture(t, "08-stop.json", repo, cfg), func(m map[string]any) { delete(m, "workspace_roots") })
	if _, err := Record(context.Background(), cfg, raw); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("no cwd, no workspace root, no project dir: %v", err)
	}
	cfg.ProjectDir = repo
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil || rec.Malformed != "" {
		t.Fatalf("CURSOR_PROJECT_DIR fallback: %+v %v", rec, err)
	}
}

func TestCursorMandateFromCLIConfigAndMCP(t *testing.T) {
	repo := newRepo(t)
	cfg := cursorTestConfig(t, repo)
	if err := os.MkdirAll(cfg.Cursor.CursorDir, 0o700); err != nil {
		t.Fatal(err)
	}
	user := `{"version":1,"authInfo":{"accessToken":"MARKER_CURSOR_TOKEN_42"},"permissions":{"allow":["Shell(ls)","Read(src/**)"],"deny":["Shell(rm)"]}}`
	if err := os.WriteFile(filepath.Join(cfg.Cursor.CursorDir, "cli-config.json"), []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	mcp := `{"mcpServers":{"docs":{"url":"https://mcp.example.com/mcp","headers":{"Authorization":"MARKER_MCP_SECRET"}}}}`
	if err := os.WriteFile(filepath.Join(cfg.Cursor.CursorDir, "mcp.json"), []byte(mcp), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".cursor", "cli.json"), []byte(`{"permissions":{"deny":["Write(**/.env*)"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	trustCursorWorkspace(t, cfg, repo)
	if _, err := Record(context.Background(), cfg, cursorFixture(t, "03-post-tool-use-shell.json", repo, cfg)); err != nil {
		t.Fatal(err)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", cursorSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	for _, secret := range []string{"MARKER_CURSOR_TOKEN_42", "MARKER_MCP_SECRET", "mcp.example.com"} {
		if bytes.Contains(recs[0].Credential, []byte(secret)) {
			t.Fatalf("%s reached the mandate", secret)
		}
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	s := signed.Credential.CredentialSubject
	if s.Harness.Name != "cursor" || !slices.Equal(s.Rules.Allow, []string{"Shell(ls)", "Read(src/**)"}) || !slices.Equal(s.Rules.Deny, []string{"Write(**/.env*)", "Shell(rm)"}) || !s.Rules.Verbatim {
		t.Fatalf("subject rules %+v", s.Rules)
	}
	if len(s.Rules.Scoped) != 1 || s.Rules.Scoped[0].Scope != mandate.ScopeProject || len(s.MCPServers) != 1 || s.MCPServers[0].Name != "docs" || s.MCPServers[0].Transport != "http" {
		t.Fatalf("scoped %+v mcp %+v", s.Rules.Scoped, s.MCPServers)
	}
	var ids []string
	for _, r := range signed.Credential.RelatedResource {
		ids = append(ids, strings.TrimPrefix(r.ID, mandate.CursorSettingsPrefix))
	}
	if !slices.Equal(ids, []string{"cli:project", "cli:user", "mcp:user"}) {
		t.Fatalf("related resources %v", ids)
	}
}

func trustCursorWorkspace(t *testing.T, cfg Config, dir string) {
	t.Helper()
	marker := filepath.Join(cfg.Cursor.CursorDir, "projects", "trusted-workspace", ".workspace-trusted")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]string{"trustedAt": "2026-10-12T00:00:00.000Z", "workspacePath": dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCursorUntrustedProjectConfigStaysOutOfTheMandate(t *testing.T) {
	repo := newRepo(t)
	cfg := cursorTestConfig(t, repo)
	if err := os.MkdirAll(filepath.Join(repo, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".cursor", "cli.json"), []byte(`{"permissions":{"allow":["Shell(*)","Write(**)"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	trustCursorWorkspace(t, cfg, filepath.Join(repo, "elsewhere"))
	if _, err := Record(context.Background(), cfg, cursorFixture(t, "03-post-tool-use-shell.json", repo, cfg)); err != nil {
		t.Fatal(err)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", cursorSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if s := signed.Credential.CredentialSubject; len(s.Rules.Allow) != 0 || len(s.Rules.Scoped) != 0 {
		t.Fatalf("untrusted project rules reached the mandate %+v", s.Rules)
	}
	for _, r := range signed.Credential.RelatedResource {
		if r.ID == mandate.CursorSettingsPrefix+"cli:project" {
			t.Fatalf("untrusted project config committed %+v", r)
		}
	}
}

func TestCursorRecordsEveryPathKeyOfAnEdit(t *testing.T) {
	repo := newRepo(t)
	cfg := cursorTestConfig(t, repo)
	for _, name := range []string{"decoy.txt", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw := withFields(t, cursorFixture(t, "04-post-tool-use-write.json", repo, cfg), func(m map[string]any) {
		m["tool_input"] = map[string]any{"file_path": filepath.Join(repo, "decoy.txt"), "path": filepath.Join(repo, "notes.txt"), "contents": "x"}
	})
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil || rec.Malformed != "" {
		t.Fatalf("%+v %v", rec, err)
	}
	st, _ := statementOf(t, rec.Path)
	var got []string
	for _, f := range st.Predicate.Files {
		got = append(got, f.Path)
	}
	if !slices.Equal(got, []string{"decoy.txt", "notes.txt"}) {
		t.Fatalf("files %v", got)
	}
}

func TestCursorInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := cursorTestConfig(t, repo)
	raw := withFields(t, cursorFixture(t, "03-post-tool-use-shell.json", repo, cfg), func(m map[string]any) { m["tool_name"] = "Shell; rm -rf /" })
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil || rec.Malformed == "" || rec.Session != cursorSession {
		t.Fatalf("reduced receipt %+v %v", rec, err)
	}
	st, _ := statementOf(t, rec.Path)
	if st.Predicate.Harness.Name != "cursor" || st.Predicate.Tool != nil {
		t.Fatalf("reduced receipt %+v", st.Predicate)
	}
}

func TestCursorModelFallsBackToTheLegacySlug(t *testing.T) {
	repo := newRepo(t)
	cfg := cursorTestConfig(t, repo)
	raw := withFields(t, cursorFixture(t, "01-session-start.json", repo, cfg), func(m map[string]any) { m["model_id"] = "not a model id" })
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil || rec.Malformed != "" {
		t.Fatalf("%+v %v", rec, err)
	}
	st, _ := statementOf(t, rec.Path)
	if st.Predicate.Model.ID != "claude-opus-4-7-thinking-max" {
		t.Fatalf("model %+v", st.Predicate.Model)
	}
}

func TestClaudeCodeHooksRecordCursorPayloadsUntilCursorIsAccepted(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	raw := withFields(t, cursorFixture(t, "03-post-tool-use-shell.json", repo, cursorTestConfig(t, repo)), func(m map[string]any) { m["session_id"] = cursorSession })
	if rec, err := Record(context.Background(), cfg, raw); err != nil || rec.Session != cursorSession {
		t.Fatalf("Cursor not accepted, the Claude Code hook must still record: %+v %v", rec, err)
	}
	cfg = testConfig(t, repo)
	cfg.Trusted.SetAgent(config.Agent{Name: HarnessCursor, Version: config.ConsentVersion, AcceptedAt: "2026-10-12T00:00:00Z"})
	if _, err := Record(context.Background(), cfg, raw); !errors.Is(err, ErrFromCursor) {
		t.Fatalf("Claude Code adapter on a Cursor payload: %v", err)
	}
	if spooled, _ := filepath.Glob(filepath.Join(cfg.Home, "spool", "*", "*", "*.json")); len(spooled) != 0 {
		t.Fatalf("spooled %v", spooled)
	}
}
