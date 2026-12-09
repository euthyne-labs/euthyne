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

const copilotSession = "4f8c2a1e-6b3d-4e9a-9c7f-2d5e8a1b3c4d"

var copilotFixtureEvents = map[string]string{
	"01-session-start.json":                  "sessionStart",
	"02-user-prompt-submitted.json":          "userPromptSubmitted",
	"03-post-tool-use-bash.json":             "postToolUse",
	"04-post-tool-use-create.json":           "postToolUse",
	"05-post-tool-use-edit-string-args.json": "postToolUse",
	"06-post-tool-use-failure.json":          "postToolUseFailure",
	"07-subagent-start.json":                 "subagentStart",
	"08-post-tool-use-in-subagent.json":      "postToolUse",
	"09-subagent-stop.json":                  "subagentStop",
	"10-agent-stop.json":                     "agentStop",
	"11-session-end.json":                    "sessionEnd",
	"12-pre-tool-use-bash.json":              "preToolUse",
}

func copilotTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "copilot-user")
	cfg.Harness = HarnessCopilot
	cfg.Copilot = mandate.CopilotPaths{Home: home, CopilotHome: filepath.Join(home, ".copilot")}
	return cfg
}

func copilotFixture(t *testing.T, name, repo string, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "copilot", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.NewReplacer("${REPO}", repo, "${COPILOT_HOME}", cfg.Copilot.CopilotHome).Replace(string(raw)))
}

func recordCopilot(t *testing.T, cfg Config, name, repo string) (receipt.Action, receipt.Statement, Recorded) {
	t.Helper()
	cfg.Event = copilotFixtureEvents[name]
	rec, err := Record(context.Background(), cfg, copilotFixture(t, name, repo, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Malformed != "" {
		t.Fatalf("%s recorded as malformed: %s", name, rec.Malformed)
	}
	st, _ := statementOf(t, rec.Path)
	return st.Predicate, st, rec
}

func TestCopilotFixturesMatchTheDocumentedPayloads(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "copilot", "hooks-reference.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ref struct {
		SubagentFields []string `json:"subagentFields"`
		Events         map[string]struct {
			Required []string `json:"required"`
			Optional []string `json:"optional"`
		} `json:"events"`
	}
	if err := json.Unmarshal(raw, &ref); err != nil {
		t.Fatal(err)
	}
	fixtures, err := filepath.Glob(filepath.Join("testdata", "copilot", "[0-9]*.json"))
	if err != nil || len(fixtures) != len(copilotFixtureEvents) {
		t.Fatalf("fixtures %v %v", fixtures, err)
	}
	covered := map[string]bool{}
	for _, f := range fixtures {
		event := copilotFixtureEvents[filepath.Base(f)]
		spec, ok := ref.Events[event]
		if !ok {
			t.Fatalf("%s: %q is not a documented event", f, event)
		}
		covered[event] = true
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, field := range spec.Required {
			if _, ok := payload[field]; !ok {
				t.Errorf("%s lacks %s, which the reference requires for %s", filepath.Base(f), field, event)
			}
		}
		known := slices.Concat(spec.Required, spec.Optional, ref.SubagentFields)
		for field := range payload {
			if !slices.Contains(known, field) {
				t.Errorf("%s has %s, which the reference does not list for %s", filepath.Base(f), field, event)
			}
		}
	}
	for _, event := range []string{"sessionStart", "userPromptSubmitted", "postToolUse", "postToolUseFailure", "subagentStart", "subagentStop", "agentStop", "sessionEnd"} {
		if !covered[event] {
			t.Errorf("no fixture for %s", event)
		}
	}
}

func TestCopilotRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/copilot-live.git")
	cfg := copilotTestConfig(t, repo)
	markers := []string{"run echo then write the notes", "hello-from-mock", "written by the mock model", "Print a greeting"}

	steps := []string{"01-session-start.json", "02-user-prompt-submitted.json", "03-post-tool-use-bash.json", "04-post-tool-use-create.json", "05-post-tool-use-edit-string-args.json", "10-agent-stop.json"}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "tool.post", "turn.end"}
	var actions []receipt.Action
	prev := ""
	for i, name := range steps {
		switch name {
		case "04-post-tool-use-create.json":
			if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("written by the mock model\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		case "05-post-tool-use-edit-string-args.json":
			if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello!\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, _, rec := recordCopilot(t, cfg, name, repo)
		if a.Harness.Name != "copilot" || a.Event != copilotFixtureEvents[name] || a.EventType != wantTypes[i] || a.Session.ID != copilotSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "unknown" || a.Model.Source != receipt.ModelSourceUnknown || a.Usage != nil {
			t.Fatalf("%s: model %+v usage %+v, Copilot CLI reports neither to hooks", name, a.Model, a.Usage)
		}
		if a.Mandate == nil || a.Check == nil || a.Check.Result != receipt.CheckUnknown || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/copilot-live.git" {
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
	}

	bash, create, edit := actions[2], actions[3], actions[4]
	if bash.Tool == nil || bash.Tool.Name != "bash" || bash.Tool.Kind != "shell" || bash.Tool.Outcome != receipt.OutcomeOK || len(bash.Files) != 0 {
		t.Fatalf("bash tool %+v files %+v", bash.Tool, bash.Files)
	}
	if bash.Check.Reason != mandate.ReasonUndecidable {
		t.Fatalf("bash check %+v, want undecidable while Copilot permissions are not read", bash.Check)
	}
	if create.Tool == nil || create.Tool.Kind != "edit" || !slices.Equal(create.Files, []receipt.File{{Path: "notes.txt", Blob: git(t, repo, "hash-object", "notes.txt")}}) {
		t.Fatalf("create tool %+v files %+v", create.Tool, create.Files)
	}
	if edit.Tool == nil || edit.Tool.Name != "edit" || !slices.Equal(edit.Files, []receipt.File{{Path: "README.md", Blob: git(t, repo, "hash-object", "README.md")}}) {
		t.Fatalf("edit with string toolArgs: tool %+v files %+v", edit.Tool, edit.Files)
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", copilotSession)
	if err != nil || len(recs) == 0 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if s := signed.Credential.CredentialSubject; s.Harness.Name != "copilot" || s.Rules.Verbatim {
		t.Fatalf("mandate subject %+v", s)
	}
}

func TestCopilotRemainingEvents(t *testing.T) {
	repo := newRepo(t)
	cfg := copilotTestConfig(t, repo)
	recordCopilot(t, cfg, "01-session-start.json", repo)

	fail, st, _ := recordCopilot(t, cfg, "06-post-tool-use-failure.json", repo)
	if fail.EventType != "tool.fail" || fail.Tool == nil || fail.Tool.Kind != "read" || fail.Tool.Outcome != receipt.OutcomeError {
		t.Fatalf("failure %q tool %+v", fail.EventType, fail.Tool)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,tool_input,error" {
		t.Fatalf("failure subjects %s", got)
	}
	start, _, _ := recordCopilot(t, cfg, "07-subagent-start.json", repo)
	if start.EventType != "subagent.start" || start.Agent != nil {
		t.Fatalf("subagent start %q agent %+v", start.EventType, start.Agent)
	}
	inner, _, _ := recordCopilot(t, cfg, "08-post-tool-use-in-subagent.json", repo)
	stop, st, _ := recordCopilot(t, cfg, "09-subagent-stop.json", repo)
	for _, a := range []receipt.Action{inner, stop} {
		if a.Agent == nil || a.Agent.ID != "explore-7d1e2f" || a.Agent.Type != "explore" {
			t.Fatalf("%s agent %+v", a.Event, a.Agent)
		}
	}
	if inner.Tool == nil || inner.Tool.Kind != "search" || stop.EventType != "subagent.stop" {
		t.Fatalf("subagent tool %+v stop %q", inner.Tool, stop.EventType)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,last_assistant_message" {
		t.Fatalf("subagent stop subjects %s", got)
	}
	end, st, _ := recordCopilot(t, cfg, "11-session-end.json", repo)
	if end.EventType != "session.end" {
		t.Fatalf("session end %q", end.EventType)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,reason" {
		t.Fatalf("session end subjects %s", got)
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(copilotSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived sessionEnd: %v", err)
	}
}

func TestCopilotMandateFingerprintsTheSettingsFiles(t *testing.T) {
	repo := newRepo(t)
	cfg := copilotTestConfig(t, repo)
	const marker = "MARKER_COPILOT_SETTING_31"
	for _, p := range []string{
		filepath.Join(cfg.Copilot.CopilotHome, "settings.json"),
		filepath.Join(repo, ".github", "copilot", "settings.json"),
		filepath.Join(repo, ".github", "copilot", "settings.local.json"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(`{"model":"`+marker+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	recordCopilot(t, cfg, "03-post-tool-use-bash.json", repo)
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", copilotSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte(marker)) {
		t.Fatal("a Copilot setting reached the mandate in plaintext")
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range signed.Credential.RelatedResource {
		ids = append(ids, r.ID)
	}
	if !slices.Equal(ids, []string{"urn:euthyne:settings:copilot:user"}) {
		t.Fatalf("related resources %v, project settings from a folder of unknown trust must stay out", ids)
	}
	if signed.Credential.CredentialSubject.Rules.Verbatim {
		t.Fatal("the mandate claims a complete rule set")
	}
}

func TestCopilotNativePathWinsOverFilePath(t *testing.T) {
	got := copilotPaths(map[string]any{"path": "/repo/native.txt", "file_path": "/repo/other.txt"})
	if len(got) != 1 || got[0].value != "/repo/native.txt" || got[0].field != "tool_input.path" {
		t.Fatalf("paths %+v", got)
	}
}

func TestClaudeHookRunByCopilotIsSkipped(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	raw := []byte(`{"hook_event_name":"Stop","session_id":"` + copilotSession + `","timestamp":"2026-10-19T09:40:09.000Z","cwd":"` + repo + `","transcript_path":"/tmp/t.jsonl","stop_reason":"end_turn","stop_hook_active":false}`)
	if _, err := Record(context.Background(), cfg, raw); err != nil {
		t.Fatalf("skipped while Copilot CLI capture is not installed: %v", err)
	}
	cfg.Trusted.SetAgent(config.Agent{Name: "copilot", Version: config.ConsentVersion, AcceptedAt: "2026-10-19T00:00:00Z"})
	if _, err := Record(context.Background(), cfg, raw); !errors.Is(err, ErrFromCopilot) {
		t.Fatalf("Copilot payload in the Claude Code path: %v", err)
	}
	claude := []byte(`{"hook_event_name":"Stop","session_id":"claude-1","cwd":"` + repo + `","transcript_path":"/tmp/t.jsonl","permission_mode":"default"}`)
	if _, err := Record(context.Background(), cfg, claude); err != nil {
		t.Fatalf("a Claude Code payload was not recorded beside Copilot CLI: %v", err)
	}
}

func TestCopilotInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := copilotTestConfig(t, repo)
	cfg.ProjectDir = repo
	const marker = "MARKER_COPILOT_BAD_77"
	cases := map[string]struct{ event, raw string }{
		"not json":       {"postToolUse", "nope " + marker},
		"no event":       {"", `{"sessionId":"s1","timestamp":1,"cwd":"` + repo + `"}`},
		"event argument": {"post" + marker + "!", `{"sessionId":"s1","timestamp":1,"cwd":"` + repo + `"}`},
		"tool name":      {"postToolUse", `{"sessionId":"s1","timestamp":1,"cwd":"` + repo + `","toolName":"bash\n` + marker + `"}`},
		"agent id":       {"subagentStop", `{"sessionId":"s1","timestamp":1,"cwd":"` + repo + `","agentId":"../` + marker + `"}`},
		"transcript":     {"agentStop", `{"sessionId":"s1","timestamp":1,"cwd":"` + repo + `","transcriptPath":"rel/` + marker + `"}`},
		"tool args":      {"postToolUse", `{"sessionId":"s1","timestamp":1,"cwd":"` + repo + `","toolName":"bash","toolArgs":"` + "\\ud800" + marker + `"}`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := cfg
			cfg.Event = c.event
			rec, err := Record(context.Background(), cfg, []byte(c.raw))
			if err != nil || rec.Malformed == "" {
				t.Fatalf("not recorded as malformed: %+v %v", rec, err)
			}
			if strings.Contains(rec.Malformed, marker) || bytes.Contains(plaintext(t, rec.Path), []byte(marker)) {
				t.Fatal("the invalid value reached the reason or the receipt")
			}
			st, _ := statementOf(t, rec.Path)
			if st.Predicate.Harness.Name != "copilot" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
			if name != "not json" && st.Predicate.Session.ID != "s1" {
				t.Fatalf("reduced receipt filed under session %q, not the payload's sessionId", st.Predicate.Session.ID)
			}
		})
	}
}

func TestCopilotOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := copilotTestConfig(t, enrolled)
	cfg.Event = "sessionStart"
	if _, err := Record(context.Background(), cfg, copilotFixture(t, "01-session-start.json", other, cfg)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("copilot session in a repository that was never enrolled: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v", files)
	}
}
