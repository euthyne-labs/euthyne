package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const devinTrajectory = "9b2f4c1e-5d7a-4e3b-8c6f-1a2b3c4d5e6f"

var devinDocumentedToolInfo = map[string][]string{
	"pre_user_prompt":       {"user_prompt"},
	"post_read_code":        {"file_path"},
	"post_write_code":       {"edits", "file_path"},
	"post_run_command":      {"command_line", "cwd"},
	"post_mcp_tool_use":     {"mcp_result", "mcp_server_name", "mcp_tool_arguments", "mcp_tool_name"},
	"post_cascade_response": {"response"},
}

func devinTestConfig(t *testing.T, hookDir string, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	cfg.Harness = HarnessDevin
	cfg.HookDir = hookDir
	return cfg
}

func devinFixture(t *testing.T, name, repo string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "devin", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.ReplaceAll(string(raw), "${REPO}", repo))
}

func TestDevinFixturesFollowTheDocumentedPayload(t *testing.T) {
	fixtures, err := filepath.Glob(filepath.Join("testdata", "devin", "[0-9]*.json"))
	if err != nil || len(fixtures) != len(devinDocumentedToolInfo) {
		t.Fatalf("fixtures %v %v", fixtures, err)
	}
	common := []string{"agent_action_name", "execution_id", "model_name", "timestamp", "tool_info", "trajectory_id"}
	for _, f := range fixtures {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if keys := slices.Sorted(maps.Keys(payload)); !slices.Equal(keys, common) {
			t.Errorf("%s: top-level fields %v, documented %v", filepath.Base(f), keys, common)
		}
		var event string
		_ = json.Unmarshal(payload["agent_action_name"], &event)
		var info map[string]json.RawMessage
		if err := json.Unmarshal(payload["tool_info"], &info); err != nil {
			t.Fatal(err)
		}
		keys := slices.Sorted(maps.Keys(info))
		want, ok := devinDocumentedToolInfo[event]
		if !ok || !slices.Equal(keys, want) {
			t.Errorf("%s: tool_info %v, documented for %s %v", filepath.Base(f), keys, event, want)
		}
		if _, captured := devinEventTypes[event]; !captured {
			t.Errorf("%s: %s is not a captured event", filepath.Base(f), event)
		}
	}
}

func TestDevinRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/devin-live.git")
	cfg := devinTestConfig(t, repo, repo)
	markers := []string{"echo hello", "import sys", "npm install package-name", "my-cool-repo", "Planner Response"}
	steps := []struct {
		name, eventType, tool, kind string
		fields                      []string
	}{
		{"01-pre-user-prompt.json", "prompt.submit", "", "", []string{"user_prompt"}},
		{"02-post-read-code.json", "tool.post", "read_code", "read", nil},
		{"03-post-write-code.json", "tool.post", "write_code", "edit", []string{"edits"}},
		{"04-post-run-command.json", "tool.post", "run_command", "shell", []string{"command_line"}},
		{"05-post-mcp-tool-use.json", "tool.post", "mcp__github__list_commits", "mcp", []string{"mcp_tool_arguments", "mcp_result"}},
		{"06-post-cascade-response.json", "turn.end", "", "", []string{"response"}},
	}
	prev := ""
	var actions []receipt.Action
	for _, s := range steps {
		if s.name == "03-post-write-code.json" {
			if err := os.WriteFile(filepath.Join(repo, "file.py"), []byte("import os\nimport sys\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		rec, err := Record(context.Background(), cfg, devinFixture(t, s.name, repo))
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if rec.Malformed != "" {
			t.Fatalf("%s recorded as malformed: %s", s.name, rec.Malformed)
		}
		st, v := statementOf(t, rec.Path)
		a := st.Predicate
		if a.Harness.Name != "devin-desktop" || a.EventType != s.eventType || a.Session.ID != devinTrajectory || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", s.name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "unknown" || a.Model.Source != receipt.ModelSourceUnknown {
			t.Fatalf("%s: a display name became a model id: %+v", s.name, a.Model)
		}
		if a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/devin-live.git" || a.Mandate == nil || a.Check == nil {
			t.Fatalf("%s: repo %+v mandate %+v check %+v", s.name, a.Repo, a.Mandate, a.Check)
		}
		if a.Check.Result != receipt.CheckUnknown {
			t.Fatalf("%s: check %+v with no Cascade policy read", s.name, a.Check)
		}
		switch {
		case s.tool == "" && a.Tool != nil:
			t.Fatalf("%s: tool %+v", s.name, a.Tool)
		case s.tool != "" && (a.Tool == nil || a.Tool.Name != s.tool || a.Tool.Kind != s.kind):
			t.Fatalf("%s: tool %+v", s.name, a.Tool)
		}
		names := map[string]bool{}
		for _, sub := range st.Subject {
			names[sub.Name] = true
		}
		for _, f := range append([]string{"hook_payload"}, s.fields...) {
			if !names[f] {
				t.Fatalf("%s: no %s commitment in %v", s.name, f, names)
			}
		}
		for _, m := range markers {
			if bytes.Contains(plaintext(t, rec.Path), []byte(m)) {
				t.Fatalf("%q from %s reached the receipt", m, s.name)
			}
		}
		prev = v.Digest.String()
		actions = append(actions, st.Predicate)
	}

	read, write, mcp := actions[1], actions[2], actions[4]
	if want := []receipt.File{{Path: "README.md", Blob: git(t, repo, "hash-object", "README.md")}}; !slices.Equal(read.Files, want) {
		t.Fatalf("read files %+v, want %+v", read.Files, want)
	}
	if want := []receipt.File{{Path: "file.py", Blob: git(t, repo, "hash-object", "file.py")}}; !slices.Equal(write.Files, want) {
		t.Fatalf("write files %+v, want %+v", write.Files, want)
	}
	if mcp.Tool.MCP == nil || *mcp.Tool.MCP != (receipt.MCPTool{Server: "github", Tool: "list_commits"}) {
		t.Fatalf("mcp %+v", mcp.Tool.MCP)
	}
	if actions[0].Check.Reason != mandate.ReasonNoAction || actions[3].Check.Reason != mandate.ReasonUndecidable {
		t.Fatalf("prompt check %+v, command check %+v", actions[0].Check, actions[3].Check)
	}
	for _, a := range actions {
		if a.EventType == "session.end" || a.Usage != nil {
			t.Fatalf("%s: type %s usage %+v", a.Event, a.EventType, a.Usage)
		}
	}
	if !cfg.sessions().Exists(devinTrajectory) {
		t.Fatal("the session key went away without a session end event")
	}

	recs, err := mandate.Store{Home: cfg.Home}.Session("local", devinTrajectory)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	subject := signed.Credential.CredentialSubject
	if subject.Harness.Name != "devin-desktop" || subject.Rules.Verbatim || len(signed.Credential.RelatedResource) != 0 {
		t.Fatalf("mandate subject %+v related %v", subject, signed.Credential.RelatedResource)
	}
}

func TestDevinModelName(t *testing.T) {
	repo := newRepo(t)
	cfg := devinTestConfig(t, repo, repo)
	prompt := string(devinFixture(t, "01-pre-user-prompt.json", repo))
	cases := []struct {
		payload string
		want    receipt.Model
	}{
		{strings.Replace(prompt, `"Claude Sonnet 4"`, `"SWE-1.5"`, 1), receipt.Model{ID: "SWE-1.5", Source: receipt.ModelSourceHook}},
		{strings.Replace(prompt, `"model_name": "Claude Sonnet 4",`, "", 1), receipt.Model{ID: "SWE-1.5", Source: receipt.ModelSourceHook}},
		{strings.Replace(prompt, `"Claude Sonnet 4"`, `"Unknown"`, 1), receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}},
		{prompt, receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}},
	}
	for i, c := range cases {
		rec, err := Record(context.Background(), cfg, []byte(c.payload))
		if err != nil || rec.Malformed != "" {
			t.Fatalf("case %d: %+v %v", i, rec, err)
		}
		st, _ := statementOf(t, rec.Path)
		if st.Predicate.Model != c.want {
			t.Fatalf("case %d: model %+v, want %+v", i, st.Predicate.Model, c.want)
		}
	}
}

func TestDevinInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := devinTestConfig(t, repo, repo)
	const marker = "MARKER_DEVIN_BAD_41"
	cases := map[string]string{
		"not json":       "nope " + marker,
		"trajectory":     `{"agent_action_name":"pre_user_prompt","trajectory_id":"../` + marker + `","tool_info":{}}`,
		"event name":     `{"agent_action_name":"Post Run ` + marker + `","trajectory_id":"t1","tool_info":{}}`,
		"tool info":      `{"agent_action_name":"post_run_command","trajectory_id":"t1","tool_info":["` + marker + `"]}`,
		"command type":   `{"agent_action_name":"post_run_command","trajectory_id":"t1","tool_info":{"command_line":{"x":"` + marker + `"}}}`,
		"mcp server":     `{"agent_action_name":"post_mcp_tool_use","trajectory_id":"t1","tool_info":{"mcp_server_name":"git hub ` + marker + `","mcp_tool_name":"x"}}`,
		"file path":      `{"agent_action_name":"post_write_code","trajectory_id":"t1","tool_info":{"file_path":"` + repo + `/a\u0001` + marker + `"}}`,
		"model as array": `{"agent_action_name":"pre_user_prompt","trajectory_id":"t1","model_name":["` + marker + `"],"tool_info":{}}`,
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
			if st.Predicate.Harness.Name != "devin-desktop" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
		})
	}
}

func TestDevinNeedsTheHookWorkingDirectory(t *testing.T) {
	repo := newRepo(t)
	for _, dir := range []string{"", "relative/dir"} {
		cfg := devinTestConfig(t, dir, repo)
		if _, err := Record(context.Background(), cfg, devinFixture(t, "04-post-run-command.json", repo)); !errors.Is(err, ErrNotEnrolled) {
			t.Fatalf("hook dir %q: %v", dir, err)
		}
	}
}

func TestDevinOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := devinTestConfig(t, other, enrolled)
	if _, err := Record(context.Background(), cfg, devinFixture(t, "04-post-run-command.json", other)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Devin Desktop workspace that was never enrolled: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v", files)
	}
}
