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

const hermesSession = "20261019_101500_3f9a2c1d"

func hermesTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "hermes-user")
	cfg.Harness = HarnessHermes
	cfg.Hermes = HermesPaths{Home: home, HermesHome: filepath.Join(home, ".hermes")}
	return cfg
}

func hermesFixture(t *testing.T, name, repo string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "hermes", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(raw), "${REPO}", repo))
}

func recordHermes(t *testing.T, cfg Config, raw []byte) (receipt.Action, receipt.Statement, Recorded) {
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

func TestHermesRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/hermes-live.git")
	cfg := hermesTestConfig(t, repo)
	const secret = "MARKER_HERMES_API_KEY_31"
	if err := os.MkdirAll(cfg.Hermes.HermesHome, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.Hermes.Config(), []byte("model:\n  default: anthropic/claude-sonnet-4.6\napi_key: "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	markers := []string{"run echo then write the notes file", "hello-from-mock", "written by the mock model", "rm -rf build", "mock issue", "summarise the notes file", "The notes file says hello", secret}

	fixtures, err := filepath.Glob(filepath.Join("testdata", "hermes", "[0-9]*.json"))
	fixtures = slices.DeleteFunc(fixtures, func(f string) bool { return strings.Contains(f, "pre-tool-call") })
	if err != nil || len(fixtures) != 10 {
		t.Fatalf("fixtures %v %v", fixtures, err)
	}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "tool.fail", "tool.post", "subagent.start", "subagent.stop", "turn.end", "session.end"}
	var actions []receipt.Action
	var statements []receipt.Statement
	prev := ""
	for i, f := range fixtures {
		name := filepath.Base(f)
		if strings.Contains(name, "write-file") {
			if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("written by the mock model\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, st, rec := recordHermes(t, cfg, hermesFixture(t, name, repo))
		if a.Harness.Name != "hermes" || a.EventType != wantTypes[i] || a.Session.ID != hermesSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "anthropic/claude-sonnet-4.6" || a.Model.Source != receipt.ModelSourceHook {
			t.Fatalf("%s: model %+v", name, a.Model)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/hermes-live.git" {
			t.Fatalf("%s: mandate %+v check %+v repo %+v", name, a.Mandate, a.Check, a.Repo)
		}
		if a.Usage != nil {
			t.Fatalf("%s: usage %+v from a harness that reports none", name, a.Usage)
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

	if got := strings.Join(subjectNames(statements[1]), ","); got != "hook_payload,user_message" {
		t.Fatalf("prompt subjects %s", got)
	}
	terminal := actions[2]
	if terminal.Event != "post_tool_call" || terminal.Tool == nil || terminal.Tool.Name != "terminal" || terminal.Tool.Kind != "shell" || terminal.Tool.UseID != "toolu_terminal01" || terminal.Tool.Outcome != receipt.OutcomeOK || terminal.Tool.DurationMS == nil || *terminal.Tool.DurationMS != 42 {
		t.Fatalf("terminal tool %+v", terminal.Tool)
	}
	if terminal.Check.Result != receipt.CheckUnknown {
		t.Fatalf("terminal check %+v, want unknown while Hermes approvals are not evaluated", terminal.Check)
	}
	if got := strings.Join(subjectNames(statements[2]), ","); got != "hook_payload,tool_input,tool_response" {
		t.Fatalf("terminal subjects %s", got)
	}
	write := actions[3]
	if write.Tool == nil || write.Tool.Kind != "edit" || !slices.Equal(write.Files, []receipt.File{{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")}}) {
		t.Fatalf("write_file tool %+v files %+v", write.Tool, write.Files)
	}
	blocked := actions[4]
	if blocked.Tool == nil || blocked.Tool.Outcome != receipt.OutcomeDenied || blocked.Check.Result != receipt.CheckIn || blocked.Check.Source != mandate.SourceHarness {
		t.Fatalf("blocked tool %+v check %+v", blocked.Tool, blocked.Check)
	}
	mcp := actions[5]
	if mcp.Tool == nil || mcp.Tool.Kind != "mcp" || mcp.Tool.MCP == nil || mcp.Tool.MCP.Server != "github" || mcp.Tool.MCP.Tool != "get_issue" {
		t.Fatalf("mcp tool %+v", mcp.Tool)
	}
	for _, a := range actions[6:8] {
		if a.Agent == nil || a.Agent.ID != "20261019_101530_77aa01bc" || a.Agent.Type != "leaf" {
			t.Fatalf("%s agent %+v", a.Event, a.Agent)
		}
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(hermesSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived on_session_finalize: %v", err)
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", hermesSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte(secret)) {
		t.Fatal("the Hermes config reached the mandate in clear")
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	s := signed.Credential.CredentialSubject
	if s.Harness.Name != "hermes" || s.Rules.Verbatim {
		t.Fatalf("mandate subject %+v", s)
	}
	if len(signed.Credential.RelatedResource) != 1 || signed.Credential.RelatedResource[0].ID != "urn:euthyne:settings:hermes:user" {
		t.Fatalf("related resources %+v", signed.Credential.RelatedResource)
	}
}

func TestHermesPatchPaths(t *testing.T) {
	v4a := "*** Begin Patch\n*** Update File: src/a.go\n@@\n-x\n+y\n*** Add File: b.txt\n+hi\n*** End Patch\n"
	got := hermesPaths("patch", map[string]any{"mode": "patch", "patch": v4a}, "/repo")
	want := []pathRef{{field: "tool_input.patch", value: "/repo/src/a.go"}, {field: "tool_input.patch", value: "/repo/b.txt"}}
	if !slices.Equal(got, want) {
		t.Fatalf("V4A patch paths %+v", got)
	}
	if got := hermesPaths("patch", map[string]any{"path": "src/a.go", "old_string": "x", "new_string": "y"}, "/repo"); !slices.Equal(got, []pathRef{{field: "tool_input.path", value: "src/a.go"}}) {
		t.Fatalf("replace patch paths %+v", got)
	}
	if hermesPaths("terminal", map[string]any{"path": "x"}, "/repo") != nil {
		t.Fatal("terminal has no file path")
	}
}

func TestHermesInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := hermesTestConfig(t, repo)
	cfg.HookDir = repo
	const marker = "MARKER_HERMES_BAD_77"
	base := `"session_id": "` + hermesSession + `", "cwd": "` + repo + `", "profile": "default"`
	cases := map[string]string{
		"not json":        "nope " + marker,
		"unknown event":   `{"hook_event_name": "on_` + marker + `", ` + base + `, "extra": {}}`,
		"model space":     `{"hook_event_name": "pre_llm_call", ` + base + `, "extra": {"model": "gpt 5 ` + marker + `"}}`,
		"tool call id":    `{"hook_event_name": "post_tool_call", "tool_name": "terminal", ` + base + `, "extra": {"tool_call_id": "../` + marker + `"}}`,
		"status":          `{"hook_event_name": "post_tool_call", "tool_name": "terminal", ` + base + `, "extra": {"status": "OK ` + marker + `"}}`,
		"duration":        `{"hook_event_name": "post_tool_call", "tool_name": "terminal", ` + base + `, "extra": {"duration_ms": -1}}`,
		"extra not dict":  `{"hook_event_name": "post_tool_call", "tool_name": "terminal", ` + base + `, "extra": "` + marker + `"}`,
		"child role":      `{"hook_event_name": "subagent_start", ` + base + `, "extra": {"child_role": "a b ` + marker + `"}}`,
		"empty session":   `{"hook_event_name": "on_session_finalize", "session_id": "", "cwd": "` + repo + `", "extra": {"note": "` + marker + `"}}`,
		"relative cwd":    `{"hook_event_name": "on_session_start", "session_id": "` + hermesSession + `", "cwd": "rel/` + marker + `", "extra": {}}`,
		"tool name space": `{"hook_event_name": "post_tool_call", "tool_name": "rm ` + marker + `", ` + base + `, "extra": {}}`,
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
			if st.Predicate.Harness.Name != "hermes" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
		})
	}
}

func TestHermesOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := hermesTestConfig(t, enrolled)
	if _, err := Record(context.Background(), cfg, hermesFixture(t, "01-on-session-start.json", other)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Hermes session in a repository that was never enrolled: %v", err)
	}
}
