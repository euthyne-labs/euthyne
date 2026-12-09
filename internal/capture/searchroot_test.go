package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

func TestSearchesCannotReadUnderAReadDeny(t *testing.T) {
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"secrets/deep", "src"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(repo, "secrets"), filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	decide := func(match string, checks []mandate.ActionInput) policy.Decision {
		sub := policy.Subject{Enforcement: policy.ModeEnforce, OnUndecidable: policy.EffectAllow, DefaultEffect: policy.EffectAllow, Rules: []policy.Rule{
			{ID: "no-secrets", Effect: policy.EffectDeny, Match: match, Reason: "x"},
		}}
		for i := range checks {
			if checks[i].Cwd == "" {
				checks[i].Cwd = repo
			}
			checks[i].ProjectDir = repo
		}
		return policy.Decide(sub, policyInput(Config{}, event{}, checks, ""))
	}
	harness := func(a adapter, event string, payload map[string]any) []mandate.ActionInput {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := a.decode(Config{Event: event}, raw)
		if err != nil {
			t.Fatal(err)
		}
		if ev.policy != nil {
			return ev.policy
		}
		return ev.checks
	}
	grep := func(p string) []mandate.ActionInput {
		return []mandate.ActionInput{{Tool: "Grep", Input: map[string]any{"pattern": "KEY", "path": p}}}
	}
	for _, c := range []struct {
		name   string
		match  string
		checks []mandate.ActionInput
		deny   bool
	}{
		{"grep the denied directory", "Read(/secrets/**)", grep("secrets"), true},
		{"grep the repository root", "Read(/secrets/**)", grep("."), true},
		{"grep without a path", "Read(/secrets/**)", []mandate.ActionInput{{Tool: "Grep", Input: map[string]any{"pattern": "KEY"}}}, true},
		{"grep an ancestor of the repository", "Read(/secrets/**)", grep(".."), true},
		{"grep the filesystem root", "Read(/secrets/**)", grep("/"), true},
		{"grep below the denied directory", "Read(/secrets/**)", grep("secrets/deep"), true},
		{"grep through dot dot", "Read(/secrets/**)", grep("src/../secrets"), true},
		{"grep through a symlink", "Read(/secrets/**)", grep("link"), true},
		{"glob the root", "Read(/secrets/**)", []mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "**/*", "path": repo}}}, true},
		{"ls the denied directory", "Read(/secrets/**)", []mandate.ActionInput{{Tool: "LS", Input: map[string]any{"path": filepath.Join(repo, "secrets")}}}, true},
		{"grep a sibling directory", "Read(/secrets/**)", grep("src"), false},
		{"grep under any env file", "Read(**/*.env)", grep("src"), true},
		{"grep under a named segment", "Read(.env)", grep("src"), true},
		{"gemini grep_search", "Read(/secrets/**)", harness(geminiAdapter{}, "BeforeTool", map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": repo, "tool_name": "grep_search", "tool_input": map[string]any{"pattern": "KEY", "dir_path": "."}}), true},
		{"copilot grep", "Read(/secrets/**)", harness(copilotAdapter{}, "preToolUse", map[string]any{"sessionId": "s1", "cwd": repo, "toolName": "grep", "toolArgs": map[string]any{"pattern": "KEY", "path": repo}}), true},
		{"cursor Grep", "Read(/secrets/**)", harness(cursorAdapter{}, "preToolUse", map[string]any{"conversation_id": "c1", "hook_event_name": "preToolUse", "cwd": repo, "tool_name": "Grep", "tool_input": map[string]any{"pattern": "KEY", "path": repo}}), true},
		{"hermes search_files", "Read(/secrets/**)", harness(hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": repo, "tool_name": "search_files", "tool_input": map[string]any{"pattern": "KEY", "path": "."}}), true},
		{"grok grep", "Read(/secrets/**)", harness(grokAdapter{}, "PreToolUse", map[string]any{"hookEventName": "pre_tool_use", "sessionId": "s1", "cwd": repo, "toolName": "grep", "toolInput": map[string]any{"pattern": "KEY", "path": repo}}), true},
		{"claude Grep", "Read(/secrets/**)", harness(claudeAdapter{}, "", map[string]any{"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": repo, "tool_name": "Grep", "tool_input": map[string]any{"pattern": "KEY"}}), true},
	} {
		d := decide(c.match, c.checks)
		if got := d.Effect == policy.EffectDeny && d.Blocks(); got != c.deny {
			t.Errorf("%s: %s by %s, want deny %v", c.name, d.Effect, d.Rule, c.deny)
		}
	}

	sub := policy.Subject{Enforcement: policy.ModeEnforce, OnUndecidable: policy.EffectAllow, DefaultEffect: policy.EffectAllow, Rules: []policy.Rule{
		{ID: "no-secrets", Effect: policy.EffectDeny, Match: "Read(/secrets/**)", Reason: "x"},
		{ID: "public-ok", Effect: policy.EffectDeny, Match: "Read(!/secrets/public/**)", Reason: "x"},
	}}
	for root, deny := range map[string]bool{"secrets": true, ".": true, "secrets/public": false, "secrets/public/docs": false} {
		checks := grep(root)
		checks[0].Cwd, checks[0].ProjectDir = repo, repo
		d := policy.Decide(sub, policyInput(Config{}, event{}, checks, ""))
		if got := d.Effect == policy.EffectDeny && d.Blocks(); got != deny {
			t.Errorf("grep %s with the exception secrets/public: %s by %s, want deny %v: an exception cancels a deny only when it covers the whole search", root, d.Effect, d.Rule, deny)
		}
	}
}
