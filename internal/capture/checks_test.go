package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

func patchCheck(t *testing.T, s *mandate.Subject, mode, patch string) mandate.CheckResult {
	t.Helper()
	h := codexHook{ToolName: codexToolPatch, PermissionMode: mode}
	input := map[string]any{"command": patch}
	paths := codexPaths(codexToolPatch, input, "/repo")
	checks := codexChecks(h, input, paths)
	for i := range checks {
		checks[i].Cwd, checks[i].ProjectDir, checks[i].Home = "/repo", "/repo", "/home/dev"
	}
	partial := false
	for _, p := range paths {
		partial = partial || p.value == ""
	}
	return evaluate(s, checks, partial)
}

func TestPatchChecksRecordTheStrictestPath(t *testing.T) {
	s := &mandate.Subject{
		PermissionMode:     mandate.Mode{Raw: "default"},
		Rules:              mandate.Rules{Allow: []string{"Edit(src/**)"}, Deny: []string{"Edit(//etc/**)"}, Verbatim: true},
		WorkingDirectories: []string{"."},
	}
	begin, end := "*** Begin Patch\n", "*** End Patch\n"
	cases := []struct {
		name, patch, want, rule string
	}{
		{"one file in scope", begin + "*** Update File: src/a.go\n@@\n-x\n+y\n" + end, receipt.CheckIn, "Edit(src/**)"},
		{"in then out", begin + "*** Update File: src/a.go\n@@\n-x\n+y\n*** Add File: /etc/cron.d/job\n+* * * * * id\n" + end, receipt.CheckOut, "Edit(//etc/**)"},
		{"out then in", begin + "*** Delete File: /etc/hosts\n*** Update File: src/a.go\n@@\n-x\n+y\n" + end, receipt.CheckOut, "Edit(//etc/**)"},
		{"move from in to out", begin + "*** Update File: src/a.go\n*** Move to: /etc/profile.d/x.sh\n@@\n-x\n+y\n" + end, receipt.CheckOut, "Edit(//etc/**)"},
		{"in plus an unparseable header", begin + "*** Update File: src/a.go\n@@\n-x\n+y\n*** Update File:\n+z\n" + end, receipt.CheckUnknown, ""},
		{"in plus an unknown header", begin + "*** Update File: src/a.go\n*** Rename File: src/b.go\n" + end, receipt.CheckUnknown, ""},
		{"traversal out of the repository", begin + "*** Update File: src/../../etc/passwd\n" + end, receipt.CheckOut, "Edit(//etc/**)"},
		{"empty patch", begin + end, receipt.CheckUnknown, ""},
		{"no patch at all", "", receipt.CheckUnknown, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := patchCheck(t, s, "default", c.patch)
			if got.Result != c.want || got.Rule != c.rule {
				t.Fatalf("check %+v, want %s %q", got, c.want, c.rule)
			}
			if c.want == receipt.CheckUnknown && got.Reason == "" {
				t.Fatal("an unknown check carries no reason")
			}
		})
	}
	if got := patchCheck(t, s, "bypassPermissions", begin+"*** Update File: src/a.go\n*** Update File:\n"+end); got.Result != receipt.CheckUnknown || got.Reason != mandate.ReasonUndecidable {
		t.Fatalf("bypass does not make an unreadable path in scope: %+v", got)
	}
}

func TestCodexPatchReceiptCarriesTheStrictestCheck(t *testing.T) {
	repo := newRepo(t)
	cfg := codexTestConfig(t, repo)
	patch := func(text string) []byte {
		return []byte(`{"session_id":"` + codexSession + `","turn_id":"t1","transcript_path":null,"cwd":"` + repo + `","hook_event_name":"PostToolUse","model":"gpt-5.2-codex","permission_mode":"bypassPermissions","tool_name":"apply_patch","tool_input":{"command":` + jsonString(t, text) + `},"tool_response":"ok","tool_use_id":"call_p"}`)
	}
	a, _, _ := recordCodex(t, cfg, patch("*** Begin Patch\n*** Update File: README.md\n@@\n-hello\n+hi\n*** End Patch\n"))
	if a.Check.Result != receipt.CheckIn || a.Check.Source != mandate.SourceMode || len(a.Files) != 1 {
		t.Fatalf("single in-scope file: check %+v files %+v", a.Check, a.Files)
	}
	a, _, _ = recordCodex(t, cfg, patch("*** Begin Patch\n*** Update File: README.md\n*** Update File:\n*** End Patch\n"))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable || len(a.Files) != 1 {
		t.Fatalf("unreadable second path: check %+v files %+v", a.Check, a.Files)
	}
	a, _, _ = recordCodex(t, cfg, patch("*** Begin Patch\n*** End Patch\n"))
	if a.Check.Result != receipt.CheckUnknown || a.Check.Reason != mandate.ReasonUndecidable || len(a.Files) != 0 {
		t.Fatalf("empty patch: check %+v files %+v", a.Check, a.Files)
	}
}

func TestClaudeEditToolsTargetOneFile(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	if err := os.WriteFile(filepath.Join(repo, "secret.txt"), []byte("s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSettings(t, filepath.Join(repo, ".claude", "settings.json"), map[string]any{
		"permissions": map[string]any{"deny": []string{"Edit(./secret.txt)"}, "defaultMode": "acceptEdits"},
	})
	multi, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "permission_mode": "acceptEdits", "tool_name": "MultiEdit", "tool_use_id": "toolu_m",
		"tool_input": map[string]any{"file_path": filepath.Join(repo, "secret.txt"), "edits": []any{map[string]any{"old_string": "s", "new_string": "t"}, map[string]any{"old_string": "t", "new_string": "u"}}}})
	if multi.Check.Result != receipt.CheckOut || multi.Check.Rule != "Edit(./secret.txt)" || len(multi.Files) != 1 || multi.Files[0].Path != "secret.txt" {
		t.Fatalf("MultiEdit edits one file, its check must follow that file: %+v %+v", multi.Check, multi.Files)
	}
	readme, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "permission_mode": "acceptEdits", "tool_name": "MultiEdit", "tool_use_id": "toolu_r",
		"tool_input": map[string]any{"file_path": filepath.Join(repo, "README.md"), "edits": []any{map[string]any{"old_string": "hello", "new_string": "hi"}}}})
	if readme.Check.Result != receipt.CheckIn {
		t.Fatalf("MultiEdit of an allowed file: %+v", readme.Check)
	}
}

func jsonString(t *testing.T, s string) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestClaudeMandateKeepsProjectRelativeDirectories(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	writeSettings(t, filepath.Join(repo, ".claude", "settings.json"), map[string]any{
		"permissions": map[string]any{"additionalDirectories": []string{filepath.Join(repo, "sub"), "/opt/shared"}},
	})
	a, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "SessionStart"})
	recs, err := mandate.Store{Home: cfg.Home}.Session("local", a.Session.ID)
	if err != nil || len(recs) != 1 {
		t.Fatalf("mandates %d %v", len(recs), err)
	}
	signed, err := mandate.Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if got := signed.Credential.CredentialSubject.WorkingDirectories; !slices.Equal(got, []string{".", "sub", "/opt/shared"}) {
		t.Fatalf("working directories %q, want the in-project one relative", got)
	}
}

func TestHarnessesListTheRegisteredAdapters(t *testing.T) {
	if got := Harnesses(); !slices.Equal(got, []string{"claude-code", "codex", "cursor", "grok-build", "copilot", "opencode", "devin-desktop", "gemini-cli", "antigravity", "hermes"}) {
		t.Fatalf("harnesses %v", got)
	}
	for _, h := range Harnesses() {
		if a, err := adapterFor(h); err != nil || a.harness() != h {
			t.Fatalf("%s: adapter %v %v", h, a, err)
		}
	}
	if _, err := adapterFor("aider"); err == nil {
		t.Fatal("an unregistered harness got an adapter")
	}
}
