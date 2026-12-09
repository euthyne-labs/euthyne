package capture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const openCodeSession = "ses_eac7bf3e6ffeOw9ID9r4FCPwYT"

func openCodeTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "opencode-user")
	cfg.Harness = HarnessOpenCode
	cfg.OpenCode = mandate.OpenCodePaths{Home: home, ConfigDir: filepath.Join(home, ".config", "opencode")}
	return cfg
}

func openCodeFixture(t *testing.T, name, repo string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "opencode", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(raw), "${REPO}", repo))
}

func recordOpenCode(t *testing.T, cfg Config, raw []byte) (receipt.Action, receipt.Statement, Recorded) {
	t.Helper()
	rec, err := Record(context.Background(), cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Malformed != "" {
		t.Fatalf("recorded as malformed: %s", rec.Malformed)
	}
	st, _ := statementOf(t, rec.Path)
	return st.Predicate, st, rec
}

func TestOpenCodeRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/opencode-live.git")
	cfg := openCodeTestConfig(t, repo)
	markers := []string{"run echo then write notes", "hello-from-mock", "written by mock"}

	steps := []string{"01-session-created.json", "02-chat-message.json", "03-tool-execute-after-bash.json", "04-tool-execute-after-write.json", "05-session-idle.json"}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "turn.end"}
	var actions []receipt.Action
	var statements []receipt.Statement
	prev := ""
	for i, name := range steps {
		if name == "04-tool-execute-after-write.json" {
			if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("written by mock\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, st, rec := recordOpenCode(t, cfg, openCodeFixture(t, name, repo))
		if a.Harness.Name != "opencode" || a.EventType != wantTypes[i] || a.Session.ID != openCodeSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/opencode-live.git" {
			t.Fatalf("%s: mandate %+v check %+v repo %+v", name, a.Mandate, a.Check, a.Repo)
		}
		for _, m := range markers {
			if bytes.Contains(plaintext(t, rec.Path), []byte(m)) {
				t.Fatalf("%q from %s reached the receipt", m, name)
			}
		}
		_, v := statementOf(t, rec.Path)
		prev = v.Digest.String()
		actions = append(actions, a)
		statements = append(statements, st)
	}

	if actions[0].Model.Source != receipt.ModelSourceUnknown {
		t.Fatalf("session start model %+v", actions[0].Model)
	}
	for _, a := range actions[1:] {
		if a.Model.ID != "mock-1" {
			t.Fatalf("%s: model %+v", a.Event, a.Model)
		}
	}
	if got := strings.Join(subjectNames(statements[1]), ","); got != "hook_payload,prompt" {
		t.Fatalf("prompt subjects %s", got)
	}
	bash, write := actions[2], actions[3]
	if bash.Tool == nil || bash.Tool.Name != "bash" || bash.Tool.Kind != "shell" || bash.Tool.UseID != "call_1" || bash.Tool.Outcome != receipt.OutcomeOK {
		t.Fatalf("bash tool %+v", bash.Tool)
	}
	if got := strings.Join(subjectNames(statements[2]), ","); got != "hook_payload,tool_input,tool_response" {
		t.Fatalf("bash subjects %s", got)
	}
	if bash.Check.Result != receipt.CheckUnknown || bash.Check.Reason != mandate.ReasonUndecidable {
		t.Fatalf("bash check %+v", bash.Check)
	}
	if write.Tool == nil || write.Tool.Kind != "edit" || !slices.Equal(write.Files, []receipt.File{{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")}}) {
		t.Fatalf("write tool %+v files %+v", write.Tool, write.Files)
	}

	idle := actions[4]
	if idle.Usage == nil || idle.Usage.TokensIn != 3000 || idle.Usage.TokensCacheRead != 600 || idle.Usage.TokensOut != 120 || idle.Usage.Source != UsageSourceOpenCode || !slices.Equal(idle.Usage.Models, []string{"mock-1"}) {
		t.Fatalf("usage %+v", idle.Usage)
	}
	for _, a := range actions[:4] {
		if a.Usage != nil {
			t.Fatalf("%s carries usage %+v", a.Event, a.Usage)
		}
	}
}

func TestOpenCodePermissionsAndSessionEnd(t *testing.T) {
	repo := newRepo(t)
	cfg := openCodeTestConfig(t, repo)
	recordOpenCode(t, cfg, openCodeFixture(t, "01-session-created.json", repo))

	asked, _, _ := recordOpenCode(t, cfg, openCodeFixture(t, "06-permission-asked.json", repo))
	if asked.EventType != "permission.decision" || asked.Tool == nil || asked.Tool.Name != "bash" || asked.Tool.Kind != "shell" || asked.Tool.UseID != "call_1" || asked.Tool.Outcome != "" {
		t.Fatalf("permission asked %q tool %+v", asked.EventType, asked.Tool)
	}
	replied, _, _ := recordOpenCode(t, cfg, openCodeFixture(t, "07-permission-replied.json", repo))
	if replied.Tool == nil || replied.Tool.Name != "bash" || replied.Tool.Outcome != receipt.OutcomeDenied {
		t.Fatalf("permission replied tool %+v", replied.Tool)
	}
	if replied.Check.Result != receipt.CheckIn || replied.Check.Source != mandate.SourceHarness {
		t.Fatalf("a rejected call is within the mandate: %+v", replied.Check)
	}
	errored, st, _ := recordOpenCode(t, cfg, openCodeFixture(t, "09-session-error.json", repo))
	if errored.EventType != "turn.end" || strings.Join(subjectNames(st), ",") != "hook_payload,error" {
		t.Fatalf("session error %q subjects %v", errored.EventType, subjectNames(st))
	}
	end, _, _ := recordOpenCode(t, cfg, openCodeFixture(t, "10-session-deleted.json", repo))
	if end.EventType != "session.end" {
		t.Fatalf("session deleted %q", end.EventType)
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(openCodeSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived SessionDeleted: %v", err)
	}
}

func TestOpenCodePatchTouchesEveryFile(t *testing.T) {
	repo := newRepo(t)
	cfg := openCodeTestConfig(t, repo)
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("written by the mock model\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("slice!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, _, _ := recordOpenCode(t, cfg, openCodeFixture(t, "08-tool-execute-after-apply-patch.json", repo))
	want := []receipt.File{
		{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")},
		{Path: "README.md", Blob: git(t, repo, "hash-object", "README.md")},
	}
	if a.Tool == nil || a.Tool.Kind != "edit" || !slices.Equal(a.Files, want) {
		t.Fatalf("patch tool %+v files %+v", a.Tool, a.Files)
	}
}

func TestOpenCodeMandateKeepsRulesAsText(t *testing.T) {
	repo := newRepo(t)
	cfg := openCodeTestConfig(t, repo)
	if err := os.MkdirAll(cfg.OpenCode.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	user := `{
  // user defaults
  "permission": {"edit": "ask", "bash": {"git push *": "ask", "*": "allow"}},
  "mcp": {"github": {"type": "local", "command": ["npx", "MARKER_OPENCODE_SECRET_42"]}},
}`
	if err := os.WriteFile(filepath.Join(cfg.OpenCode.ConfigDir, "opencode.jsonc"), []byte(user), 0o600); err != nil {
		t.Fatal(err)
	}
	project := `{"permission": {"bash": {"rm *": "deny"}, "webfetch": "deny"}}`
	if err := os.WriteFile(filepath.Join(repo, "opencode.json"), []byte(project), 0o644); err != nil {
		t.Fatal(err)
	}
	a, _, _ := recordOpenCode(t, cfg, openCodeFixture(t, "03-tool-execute-after-bash.json", repo))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable {
		t.Fatalf("check %+v", a.Check)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", openCodeSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte("MARKER_OPENCODE_SECRET_42")) || bytes.Contains(recs[0].Credential, []byte("npx")) {
		t.Fatal("an MCP command reached the mandate")
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	s := signed.Credential.CredentialSubject
	if s.Harness.Name != "opencode" || s.Rules.Verbatim {
		t.Fatalf("subject harness %q verbatim %v", s.Harness.Name, s.Rules.Verbatim)
	}
	if !slices.Equal(s.Rules.Allow, []string{"bash(*)"}) || !slices.Equal(s.Rules.Ask, []string{"edit", "bash(git push *)"}) || !slices.Equal(s.Rules.Deny, []string{"bash(rm *)", "webfetch"}) {
		t.Fatalf("rules %+v", s.Rules)
	}
	if len(s.MCPServers) != 1 || s.MCPServers[0].Name != "github" || s.MCPServers[0].Transport != "stdio" {
		t.Fatalf("mcp %+v", s.MCPServers)
	}
	var ids []string
	for _, r := range signed.Credential.RelatedResource {
		ids = append(ids, r.ID)
	}
	if !slices.Equal(ids, []string{"urn:euthyne:settings:opencode:user:opencode.jsonc", "urn:euthyne:settings:opencode:project:opencode.json"}) {
		t.Fatalf("related resources %v", ids)
	}
}

func TestOpenCodeInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := openCodeTestConfig(t, repo)
	cfg.ProjectDir = repo
	const marker = "MARKER_OPENCODE_BAD_77"
	cases := map[string]string{
		"not json":      "nope " + marker,
		"dotted event":  `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"session.idle` + marker + `"}`,
		"tool name":     `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"ToolExecuteAfter","input":{"tool":"bash\n` + marker + `"}}`,
		"model":         `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"ChatMessage","output":{"message":{"model":{"modelID":"gpt 5 ` + marker + `"}}}}`,
		"input type":    `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"ToolExecuteAfter","input":["` + marker + `"]}`,
		"relative cwd":  `{"session_id":"s1","cwd":"repo/` + marker + `","hook_event_name":"SessionIdle"}`,
		"call id slash": `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"ToolExecuteAfter","input":{"tool":"bash","callID":"../` + marker + `"}}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			rec, err := Record(context.Background(), cfg, []byte(raw))
			if err != nil || rec.Malformed == "" {
				t.Fatalf("not recorded as malformed: %+v %v", rec, err)
			}
			if strings.Contains(rec.Malformed, marker) || bytes.Contains(plaintext(t, rec.Path), []byte(marker)) {
				t.Fatal("the invalid value reached the reason or the receipt")
			}
			st, _ := statementOf(t, rec.Path)
			if st.Predicate.Harness.Name != "opencode" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
		})
	}
}

func TestOpenCodeOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := openCodeTestConfig(t, enrolled)
	if _, err := Record(context.Background(), cfg, openCodeFixture(t, "01-session-created.json", other)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("opencode session in a repository that was never enrolled: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v", files)
	}
}

func TestOpenCodeUsageFallsBackToTheSessionTotals(t *testing.T) {
	u := &openCodeUsage{Session: &openCodeTotals{Model: "big-model"}}
	if openCodeReported(u) != nil {
		t.Fatal("no tokens became usage")
	}
	raw := []byte(`{"session":{"tokens":{"input":9000,"output":10,"reasoning":5,"cache":{"read":0,"write":0}},"cost":0.25,"model":"big-model"},"messages":[{"tokens":{"input":100,"output":1,"reasoning":0,"cache":{"read":0,"write":0}},"cost":0.01,"model":"big-model"}]}`)
	repo := newRepo(t)
	cfg := openCodeTestConfig(t, repo)
	idle := bytes.Replace(openCodeFixture(t, "05-session-idle.json", repo), []byte(`"usage":`), []byte(`"usage":`+string(raw)+`,"ignored":`), 1)
	a, _, _ := recordOpenCode(t, cfg, idle)
	if a.Usage == nil || a.Usage.TokensIn != 9000 || a.Usage.TokensOut != 15 || a.Usage.CostUSD != 0.25 {
		t.Fatalf("resumed session usage %+v", a.Usage)
	}
}
