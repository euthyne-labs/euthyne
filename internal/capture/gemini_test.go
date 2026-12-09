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

const (
	geminiSession = "87a4c39d-8f6d-48b0-89c1-3257f3759988"
	geminiChatRel = "tmp/proj/chats/session-2026-10-19T09-26-87a4c39d.jsonl"
)

func geminiTestConfig(t *testing.T, enrolledRepos ...string) Config {
	t.Helper()
	cfg := testConfig(t, enrolledRepos...)
	home := filepath.Join(cfg.Home, "gemini-user")
	cfg.Harness = HarnessGemini
	cfg.Gemini = mandate.GeminiPaths{
		Home:           home,
		GeminiDir:      filepath.Join(home, ".gemini"),
		SystemSettings: filepath.Join(cfg.Home, "gemini-system", "settings.json"),
		SystemDefaults: filepath.Join(cfg.Home, "gemini-system", "system-defaults.json"),
		TrustedFolders: filepath.Join(home, ".gemini", "trustedFolders.json"),
	}
	return cfg
}

func geminiFixture(t *testing.T, name, repo string, cfg Config) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "gemini", name))
	if err != nil {
		t.Fatal(err)
	}
	return []byte(strings.NewReplacer("${REPO}", repo, "${GEMINI_DIR}", cfg.Gemini.GeminiDir).Replace(string(raw)))
}

func installGeminiChat(t *testing.T, cfg Config, repo string) string {
	t.Helper()
	path := filepath.Join(cfg.Gemini.GeminiDir, filepath.FromSlash(geminiChatRel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, geminiFixture(t, "chat.jsonl", repo, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeGeminiSettings(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func recordGemini(t *testing.T, cfg Config, raw []byte) (receipt.Action, receipt.Statement, Recorded) {
	t.Helper()
	return recordCodex(t, cfg, raw)
}

func geminiMandate(t *testing.T, cfg Config) mandate.Subject {
	t.Helper()
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", geminiSession)
	if err != nil || len(recs) == 0 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[len(recs)-1].Credential)
	if err != nil {
		t.Fatal(err)
	}
	return signed.Credential.CredentialSubject
}

func TestGeminiRecordedSession(t *testing.T) {
	repo := newRepo(t)
	git(t, repo, "remote", "add", "origin", "https://github.com/euthyne-labs/gemini-live.git")
	cfg := geminiTestConfig(t, repo)
	installGeminiChat(t, cfg, repo)
	markers := []string{"List the files, then create b.txt containing hi.", "Process Group PGID", "Successfully created and wrote"}

	steps := []string{"01-session-start.json", "02-before-agent.json", "03-after-tool-run-shell-command.json", "04-after-tool-write-file.json", "05-after-agent.json", "06-session-end.json"}
	wantTypes := []string{"session.start", "prompt.submit", "tool.post", "tool.post", "turn.end", "session.end"}
	var actions []receipt.Action
	prev := ""
	for i, name := range steps {
		if name == "04-after-tool-write-file.json" {
			if err := os.WriteFile(filepath.Join(repo, "b.txt"), []byte("hi\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a, _, rec := recordGemini(t, cfg, geminiFixture(t, name, repo, cfg))
		if rec.Malformed != "" {
			t.Fatalf("%s recorded as malformed: %s", name, rec.Malformed)
		}
		if a.Harness.Name != "gemini-cli" || a.EventType != wantTypes[i] || a.Session.ID != geminiSession || a.Session.Prev != prev {
			t.Fatalf("%s: harness %q event %q type %q session %+v", name, a.Harness.Name, a.Event, a.EventType, a.Session)
		}
		if a.Model.ID != "gemini-2.5-flash" || a.Model.Source != receipt.ModelSourceTranscript {
			t.Fatalf("%s: model %+v", name, a.Model)
		}
		if a.Mandate == nil || a.Check == nil || a.Repo == nil || a.Repo.Remote != "https://github.com/euthyne-labs/gemini-live.git" {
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

	shell, write := actions[2], actions[3]
	if shell.Tool == nil || shell.Tool.Name != "run_shell_command" || shell.Tool.Kind != "shell" || shell.Tool.Outcome != receipt.OutcomeOK {
		t.Fatalf("shell tool %+v", shell.Tool)
	}
	if shell.Check.Result != receipt.CheckUnknown || shell.Check.Reason != mandate.ReasonNoRule {
		t.Fatalf("shell check without rules %+v", shell.Check)
	}
	if write.Tool == nil || write.Tool.Name != "write_file" || write.Tool.Kind != "edit" {
		t.Fatalf("write tool %+v", write.Tool)
	}
	if want := []receipt.File{{Path: "b.txt", Blob: git(t, repo, "hash-object", "b.txt")}}; !slices.Equal(write.Files, want) {
		t.Fatalf("write files %+v, want %+v", write.Files, want)
	}
	if a := actions[1]; a.PermissionMode == nil || a.PermissionMode.Normalized != "unknown" {
		t.Fatalf("Gemini CLI does not tell hooks its approval mode, yet the receipt names one: %+v", a.PermissionMode)
	}

	turn := actions[4]
	if turn.Usage == nil || turn.Usage.TokensIn != 300 || turn.Usage.TokensCacheRead != 60 || turn.Usage.TokensOut != 21 || turn.Usage.CostUSD != 0 || turn.Usage.Source != UsageSourceGeminiLog || !slices.Equal(turn.Usage.Models, []string{"gemini-2.5-flash"}) {
		t.Fatalf("usage from the session file %+v", turn.Usage)
	}
	for _, a := range slices.Concat(actions[:4], actions[5:]) {
		if a.Usage != nil {
			t.Fatalf("%s carries usage %+v", a.Event, a.Usage)
		}
	}
	if s := geminiMandate(t, cfg); s.Harness.Name != "gemini-cli" {
		t.Fatalf("mandate subject %+v", s)
	}
	if _, err := (keys.SessionCache{Dir: filepath.Join(cfg.Home, "sessions")}).Load(geminiSession); !errors.Is(err, keys.ErrNotFound) {
		t.Fatalf("session key survived SessionEnd: %v", err)
	}
}

func TestGeminiRemainingTools(t *testing.T) {
	repo := newRepo(t)
	cfg := geminiTestConfig(t, repo)
	read, _, _ := recordGemini(t, cfg, geminiFixture(t, "07-after-tool-read-file-error.json", repo, cfg))
	if read.Tool == nil || read.Tool.Kind != "read" || read.Tool.Outcome != receipt.OutcomeError {
		t.Fatalf("failed read %+v", read.Tool)
	}
	if read.Model.Source != receipt.ModelSourceUnknown {
		t.Fatalf("model %+v without a session file", read.Model)
	}
	search, st, _ := recordGemini(t, cfg, geminiFixture(t, "08-after-tool-google-web-search.json", repo, cfg))
	if search.Tool == nil || search.Tool.Kind != "web" || search.Web == nil || search.Web.Kind != "search" {
		t.Fatalf("web search tool %+v web %+v", search.Tool, search.Web)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,tool_input,tool_response,web_query" {
		t.Fatalf("web search subjects %s", got)
	}
	mcp, st, rec := recordGemini(t, cfg, geminiFixture(t, "09-after-tool-mcp.json", repo, cfg))
	if mcp.Tool == nil || mcp.Tool.Kind != "mcp" || mcp.Tool.MCP == nil || mcp.Tool.MCP.Server != "docs" || mcp.Tool.MCP.Tool != "search" {
		t.Fatalf("mcp tool %+v", mcp.Tool)
	}
	if got := strings.Join(subjectNames(st), ","); got != "hook_payload,tool_input,tool_response" {
		t.Fatalf("mcp subjects %s", got)
	}
	for _, m := range []string{"MARKER_GEMINI_MCP_QUERY", "MARKER_GEMINI_MCP_RESULT", "docs-mcp"} {
		if bytes.Contains(plaintext(t, rec.Path), []byte(m)) {
			t.Fatalf("%q reached the receipt", m)
		}
	}
}

func TestGeminiMandateFromSettings(t *testing.T) {
	repo := newRepo(t)
	cfg := geminiTestConfig(t, repo)
	writeGeminiSettings(t, filepath.Join(cfg.Gemini.GeminiDir, "settings.json"), `{
  // user settings
  "tools": {"allowed": ["read_file", "run_shell_command(git)"], "exclude": ["write_file"]},
  "mcpServers": {"github": {"command": "npx", "env": {"GITHUB_TOKEN": "MARKER_GEMINI_TOKEN_42"}}, "off": {"httpUrl": "https://mcp.example.com"}},
  "mcp": {"excluded": ["off"]}
}`)
	read, _, _ := recordGemini(t, cfg, geminiFixture(t, "07-after-tool-read-file-error.json", repo, cfg))
	if read.Check.Result != receipt.CheckIn || read.Check.Rule != "read_file" || read.Check.Source != mandate.SourceRule {
		t.Fatalf("read_file under tools.allowed: %+v", read.Check)
	}
	shell, _, _ := recordGemini(t, cfg, geminiFixture(t, "03-after-tool-run-shell-command.json", repo, cfg))
	if shell.Check.Result != receipt.CheckUnknown {
		t.Fatalf("ls under run_shell_command(git): %+v", shell.Check)
	}
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", geminiSession)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	if bytes.Contains(recs[0].Credential, []byte("MARKER_GEMINI_TOKEN_42")) || bytes.Contains(recs[0].Credential, []byte("npx")) {
		t.Fatal("an MCP secret or command reached the mandate")
	}
	s := geminiMandate(t, cfg)
	if !slices.Equal(s.Rules.Allow, []string{"read_file", "run_shell_command(git)"}) || !slices.Equal(s.Rules.Deny, []string{"write_file"}) || !s.Rules.Verbatim {
		t.Fatalf("rules %+v", s.Rules)
	}
	if len(s.MCPServers) != 2 || s.MCPServers[0].Name != "github" || s.MCPServers[0].Transport != "stdio" || !*s.MCPServers[0].Enabled || s.MCPServers[1].Transport != "http" || *s.MCPServers[1].Enabled {
		t.Fatalf("mcp servers %+v", s.MCPServers)
	}
	if s.DefaultMode != "" || s.Sandbox.Enabled {
		t.Fatalf("a mode or sandbox the hooks cannot see: %q %+v", s.DefaultMode, s.Sandbox)
	}
	var ids []string
	for _, r := range recs {
		signed, err := mandate.Parse(r.Credential)
		if err != nil {
			t.Fatal(err)
		}
		for _, rr := range signed.Credential.RelatedResource {
			ids = append(ids, rr.ID)
		}
	}
	if !slices.Equal(ids, []string{"urn:euthyne:settings:gemini-cli:user"}) {
		t.Fatalf("related resources %v", ids)
	}
}

func TestGeminiUntrustedProjectSettingsMakeChecksUnknown(t *testing.T) {
	repo := newRepo(t)
	cfg := geminiTestConfig(t, repo)
	writeGeminiSettings(t, filepath.Join(cfg.Gemini.GeminiDir, "settings.json"), `{"tools": {"allowed": ["read_file"]}}`)
	writeGeminiSettings(t, filepath.Join(repo, ".gemini", "settings.json"), `{"tools": {"allowed": ["run_shell_command"]}}`)
	for _, name := range []string{"03-after-tool-run-shell-command.json", "07-after-tool-read-file-error.json"} {
		a, _, _ := recordGemini(t, cfg, geminiFixture(t, name, repo, cfg))
		if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable {
			t.Fatalf("%s under an untrusted project's settings: %+v", name, a.Check)
		}
	}
	s := geminiMandate(t, cfg)
	if s.Rules.Verbatim || slices.Contains(s.Rules.Allow, "run_shell_command") {
		t.Fatalf("untrusted project rules %+v", s.Rules)
	}
}

func TestGeminiTrustedProjectSettingsApply(t *testing.T) {
	repo := newRepo(t)
	cfg := geminiTestConfig(t, repo)
	writeGeminiSettings(t, filepath.Join(repo, ".gemini", "settings.json"), `{"tools": {"allowed": ["run_shell_command"]}}`)
	writeGeminiSettings(t, cfg.Gemini.TrustedFolders, `{"`+filepath.Join(repo, "sub")+`": "TRUST_PARENT"}`)
	shell, _, _ := recordGemini(t, cfg, geminiFixture(t, "03-after-tool-run-shell-command.json", repo, cfg))
	if shell.Check.Result != receipt.CheckIn || shell.Check.Rule != "run_shell_command" {
		t.Fatalf("shell under a trusted project's tools.allowed: %+v", shell.Check)
	}
}

func TestGeminiInvalidPayloadsBecomeReducedReceipts(t *testing.T) {
	repo := newRepo(t)
	cfg := geminiTestConfig(t, repo)
	cfg.ProjectDir = repo
	const marker = "MARKER_GEMINI_BAD_77"
	cases := map[string]string{
		"not json":            "nope " + marker,
		"tool name":           `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"AfterTool","tool_name":"run_shell_command\n` + marker + `"}`,
		"mcp server":          `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"AfterTool","tool_name":"mcp_x_y","mcp_context":{"server_name":"x/` + marker + `","tool_name":"y"}}`,
		"relative transcript": `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"AfterAgent","transcript_path":"chats/` + marker + `.jsonl"}`,
		"transcript type":     `{"session_id":"s1","cwd":"` + repo + `","hook_event_name":"AfterAgent","transcript_path":7}`,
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
			if st.Predicate.Harness.Name != "gemini-cli" || len(st.Predicate.Notes) != 1 || st.Predicate.Notes[0] != receipt.NoteMalformed {
				t.Fatalf("reduced receipt %+v", st.Predicate)
			}
		})
	}
}

func TestGeminiOutsideEnrolledReposRecordsNothing(t *testing.T) {
	enrolled := newRepo(t)
	other := newRepo(t)
	cfg := geminiTestConfig(t, enrolled)
	if _, err := Record(context.Background(), cfg, geminiFixture(t, "01-session-start.json", other, cfg)); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("gemini session in a repository that was never enrolled: %v", err)
	}
	if files := spoolFiles(t, cfg); len(files) != 0 {
		t.Fatalf("spooled %v", files)
	}
}

func TestGeminiSessionFileMustBeTheSessionsOwn(t *testing.T) {
	repo := newRepo(t)
	cfg := geminiTestConfig(t, repo)
	chat := installGeminiChat(t, cfg, repo)
	elsewhere := filepath.Join(t.TempDir(), "session.jsonl")
	if err := os.WriteFile(elsewhere, geminiFixture(t, "chat.jsonl", repo, cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := bytes.Replace(geminiFixture(t, "05-after-agent.json", repo, cfg), []byte(chat), []byte(elsewhere), 1)
	a, _, _ := recordGemini(t, cfg, raw)
	if a.Usage != nil || a.Model.Source != receipt.ModelSourceUnknown {
		t.Fatalf("read a session file outside the Gemini CLI home: usage %+v model %+v", a.Usage, a.Model)
	}
	if total, _, ok := geminiUsage(chat, "another-session", cfg.Gemini.GeminiDir); ok || !total.IsZero() {
		t.Fatalf("counted the tokens of another session's file: %+v", total)
	}
	if m := geminiModel(filepath.Join(cfg.Gemini.GeminiDir, "tmp", "..", "..", "x.jsonl"), geminiSession, cfg.Gemini.GeminiDir); m != "" {
		t.Fatal("followed a path out of the Gemini CLI tmp dir")
	}
}
