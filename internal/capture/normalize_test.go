package capture

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

func TestPreToolChecksUseTheRuleVocabulary(t *testing.T) {
	const cwd = "/repo"
	for _, c := range []struct {
		name    string
		a       adapter
		event   string
		payload map[string]any
		want    []string
		inputs  []map[string]any
	}{
		{"cursor shell", cursorAdapter{}, "preToolUse", map[string]any{"conversation_id": "c1", "hook_event_name": "preToolUse", "cwd": cwd, "tool_name": "Shell", "tool_input": map[string]any{"command": "git push", "working_directory": "sub"}},
			[]string{"Bash"}, []map[string]any{{"command": "git push", "working_directory": "sub"}}},
		{"cursor read by path", cursorAdapter{}, "", map[string]any{"conversation_id": "c1", "hook_event_name": "preToolUse", "cwd": cwd, "tool_name": "Read", "tool_input": map[string]any{"path": "a.txt", "target_file": "b.txt"}},
			[]string{"Read", "Read"}, []map[string]any{{"file_path": "a.txt"}, {"file_path": "b.txt"}}},
		{"cursor mcp", cursorAdapter{}, "", map[string]any{"conversation_id": "c1", "hook_event_name": "preToolUse", "cwd": cwd, "tool_name": "MCP:create_issue", "mcp_server_name": "github", "tool_input": map[string]any{"title": "x"}},
			[]string{"mcp__github__create_issue"}, []map[string]any{{"title": "x"}}},
		{"copilot view", copilotAdapter{}, "preToolUse", map[string]any{"sessionId": "s1", "cwd": cwd, "toolName": "view", "toolArgs": `{"path":"a.txt"}`},
			[]string{"Read"}, []map[string]any{{"file_path": "a.txt"}}},
		{"gemini mcp", geminiAdapter{}, "BeforeTool", map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": cwd, "tool_name": "mcp_github_create_issue", "tool_input": map[string]any{"title": "x"}, "mcp_context": map[string]any{"server_name": "github", "tool_name": "create_issue"}},
			[]string{"mcp__github__create_issue"}, []map[string]any{{"title": "x"}}},
		{"gemini grep", geminiAdapter{}, "BeforeTool", map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": cwd, "tool_name": "grep_search", "tool_input": map[string]any{"pattern": "x", "dir_path": "src"}},
			[]string{"Grep"}, []map[string]any{{"pattern": "x", "path": "src"}}},
		{"hermes patch", hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": cwd, "tool_name": "patch", "tool_input": map[string]any{"mode": "patch", "patch": "*** Begin Patch\n*** Update File: a.go\n*** Add File: b.go\n*** End Patch\n"}},
			[]string{"Edit", "Edit"}, nil},
		{"hermes web extract", hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": cwd, "tool_name": "web_extract", "tool_input": map[string]any{"urls": []any{"https://a.example", "https://b.example"}}},
			[]string{"WebFetch", "WebFetch"}, []map[string]any{{"url": "https://a.example"}, {"url": "https://b.example"}}},
		{"copilot apply_patch", copilotAdapter{}, "preToolUse", map[string]any{"sessionId": "s1", "cwd": cwd, "toolName": "apply_patch", "toolArgs": map[string]any{"input": "*** Begin Patch\n*** Update File: a.go\n*** End Patch\n"}},
			[]string{"Edit"}, []map[string]any{{"file_path": "/repo/a.go"}}},
		{"copilot write_bash", copilotAdapter{}, "preToolUse", map[string]any{"sessionId": "s1", "cwd": cwd, "toolName": "write_bash", "toolArgs": map[string]any{"input": "git push\n"}},
			[]string{"Bash"}, []map[string]any{{"stdin": "git push\n"}}},
		{"hermes execute_code", hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": cwd, "tool_name": "execute_code", "tool_input": map[string]any{"code": "import os"}},
			[]string{"Bash"}, []map[string]any{{"script": "import os"}}},
		{"gemini web_fetch", geminiAdapter{}, "BeforeTool", map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": cwd, "tool_name": "web_fetch", "tool_input": map[string]any{"prompt": "summarise https://a.example/x and HTTPS://b.example"}},
			[]string{"", "WebFetch", "WebFetch"}, []map[string]any{{"prompt": "summarise https://a.example/x and HTTPS://b.example"}, {"url": "https://a.example/x"}, {"url": "HTTPS://b.example"}}},
		{"gemini read_many_files", geminiAdapter{}, "BeforeTool", map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": cwd, "tool_name": "read_many_files", "tool_input": map[string]any{"include": []any{"~/.euthyne/**"}}},
			[]string{"read_many_files", "Read"}, nil},
		{"hermes mcp", hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": cwd, "tool_name": "mcp__github__create_issue", "tool_input": map[string]any{"title": "x"}},
			[]string{"mcp__github__create_issue"}, []map[string]any{{"title": "x"}}},
		{"hermes mcp clamped", hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": cwd, "tool_name": "mcp__github__" + strings.Repeat("x", 51), "tool_input": map[string]any{"title": "x"}},
			[]string{"mcp__github__" + strings.Repeat("x", 51), policy.ToolUnmapped}, nil},
		{"hermes mcp without a tool", hermesAdapter{}, "pre_tool_call", map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": cwd, "tool_name": "mcp__github", "tool_input": map[string]any{"title": "x"}},
			[]string{policy.ToolUnmapped}, nil},
		{"cursor mcp without a server", cursorAdapter{}, "", map[string]any{"conversation_id": "c1", "hook_event_name": "preToolUse", "cwd": cwd, "tool_name": "MCP:create_issue", "tool_input": map[string]any{"title": "x"}},
			[]string{policy.ToolUnmapped}, nil},
		{"grok mcp", grokAdapter{}, "PreToolUse", map[string]any{"hookEventName": "pre_tool_use", "sessionId": "s1", "cwd": cwd, "toolName": "linear__save_issue", "toolInput": map[string]any{"id": "1"}},
			[]string{"mcp__linear__save_issue"}, []map[string]any{{"id": "1"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, err := json.Marshal(c.payload)
			if err != nil {
				t.Fatal(err)
			}
			ev, err := c.a.decode(Config{Event: c.event}, raw)
			if err != nil {
				t.Fatal(err)
			}
			if !ev.pre || ev.eventType != "tool.pre" {
				t.Errorf("pre %v type %q", ev.pre, ev.eventType)
			}
			var tools []string
			var inputs []map[string]any
			checks := ev.policy
			if checks == nil {
				checks = ev.checks
			}
			for _, p := range checks {
				tools, inputs = append(tools, p.Tool), append(inputs, p.Input)
			}
			if !reflect.DeepEqual(tools, c.want) || c.inputs != nil && !reflect.DeepEqual(inputs, c.inputs) {
				t.Errorf("checks %v %v, want %v %v", tools, inputs, c.want, c.inputs)
			}
		})
	}
}

func TestCodeRunnersFailClosedUnderProtection(t *testing.T) {
	for _, raw := range []string{
		`{"hook_event_name":"pre_tool_call","session_id":"s1","cwd":"/repo","tool_name":"execute_code","tool_input":{"code":"import os"}}`,
		`{"hook_event_name":"pre_tool_call","session_id":"s1","cwd":"/repo","tool_name":"process","tool_input":{"action":"write","command":"ls"}}`,
	} {
		ev, err := (hermesAdapter{}).decode(Config{}, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if rule, ok := policy.Protect(policy.Protection{}, ev.policy); !ok || rule != policy.RuleProtectDynamic {
			t.Errorf("%s: protection %q %v, want %s", raw, rule, ok, policy.RuleProtectDynamic)
		}
	}
}

func TestPreToolHookRefusesAnotherEvent(t *testing.T) {
	raw := []byte(`{"session_id":"s1","hook_event_name":"AfterTool","cwd":"/repo","tool_name":"run_shell_command","tool_input":{"command":"ls"}}`)
	var bad *MalformedError
	if _, err := (geminiAdapter{}).decode(Config{Event: "BeforeTool"}, raw); !errors.As(err, &bad) {
		t.Fatalf("an AfterTool payload on the BeforeTool hook decoded: %v", err)
	}
}

func TestShellCwdFollowsTheToolsWorkingDirectory(t *testing.T) {
	raw := []byte(`{"session_id":"s1","hook_event_name":"BeforeTool","cwd":"/repo","tool_name":"run_shell_command","tool_input":{"command":"sed -i x settings.json","dir_path":".gemini"}}`)
	ev, err := (geminiAdapter{}).decode(Config{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.policy) != 1 || ev.policy[0].Cwd != "/repo/.gemini" {
		t.Fatalf("policy checks %+v", ev.policy)
	}
}

func TestGeminiWebFetchOnlyADenyDecides(t *testing.T) {
	sub := policy.Subject{DefaultEffect: policy.EffectAllow, OnUndecidable: policy.EffectDeny, Enforcement: policy.ModeEnforce, Rules: []policy.Rule{
		{ID: "no-evil", Effect: policy.EffectDeny, Match: "WebFetch(domain:evil.com)", Reason: "x"},
		{ID: "ok", Effect: policy.EffectAllow, Match: "WebFetch(domain:ok.com)"},
	}}
	for prompt, want := range map[string]string{
		"read HTTPS://evil.com/a":          "no-evil",
		"read hTTp://evil.com":             "no-evil",
		"read https://ok.com and evil.com": policy.RuleUndecidable,
		"read evil dot com":                policy.RuleUndecidable,
		"read evil.com":                    policy.RuleUndecidable,
		"read https://ok.com":              policy.RuleUndecidable,
	} {
		raw, err := json.Marshal(map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": "/repo", "tool_name": "web_fetch", "tool_input": map[string]any{"prompt": prompt}})
		if err != nil {
			t.Fatal(err)
		}
		ev, err := (geminiAdapter{}).decode(Config{}, raw)
		if err != nil {
			t.Fatal(err)
		}
		d := policy.Decide(sub, policy.Input{Checks: ev.policy})
		if d.Rule != want || d.Effect != policy.EffectDeny {
			t.Errorf("%q: %s by %s, want deny by %s", prompt, d.Effect, d.Rule, want)
		}
	}
}

func TestCursorDefersToGrokOnlyWhenGrokDecides(t *testing.T) {
	raw := []byte(`{"hookEventName":"pre_tool_use","hook_event_name":"PreToolUse","session_id":"01a15381-b3d8-7420-a56e-7ef991a9cbcc","sessionId":"01a15381-b3d8-7420-a56e-7ef991a9cbcc","cwd":"/repo","tool_name":"run_terminal_command","tool_input":{"command":"git push"}}`)
	accepted := config.Config{Agents: []config.Agent{{Name: harnessGrok, Version: config.ConsentVersion, AcceptedAt: "2026-10-23T00:00:00Z"}}}
	for _, c := range []struct {
		name    string
		trusted config.Config
		missing bool
		skip    bool
	}{
		{"grok not accepted", config.Config{}, false, false},
		{"grok accepted, pre hook missing", accepted, true, false},
		{"grok accepted and deciding", accepted, false, true},
	} {
		cfg := Config{Trusted: c.trusted, Event: cursorPreToolUse, OwnerHookMissing: func(string) bool { return c.missing }}
		_, err := (cursorAdapter{}).decode(cfg, raw)
		if skipped := errors.Is(err, ErrCursorFromGrok); skipped != c.skip {
			t.Errorf("%s: skipped %v (%v), want %v", c.name, skipped, err, c.skip)
		}
		var bad *MalformedError
		if !c.skip && !errors.As(err, &bad) {
			t.Errorf("%s: a Grok payload on the Cursor pre-tool hook decoded (%v): it must fail closed", c.name, err)
		}
	}
}

func TestUnmappedMCPCallsAlwaysDeny(t *testing.T) {
	home := t.TempDir()
	cfg := Config{Hermes: HermesPaths{Home: home, HermesHome: home}}
	if err := os.WriteFile(cfg.Hermes.Config(), []byte("model:\n  default: x\nmcp_servers:\n  git-hub:\n    command: gh\n  git:\n    command: git\n  linear:\n    url: https://x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := policy.Subject{DefaultEffect: policy.EffectAllow, OnUndecidable: policy.EffectAllow, Enforcement: policy.ModeEnforce, Rules: []policy.Rule{
		{ID: "no-gh", Effect: policy.EffectDeny, Match: "mcp__git_hub", Reason: "x"},
		{ID: "no-git-push", Effect: policy.EffectDeny, Match: "mcp__git__hub_push", Reason: "x"},
	}}
	decide := func(a adapter, event string, payload map[string]any) policy.Decision {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		c := cfg
		c.Event = event
		ev, err := a.decode(c, raw)
		if err != nil {
			t.Fatal(err)
		}
		return policy.Decide(sub, policy.Input{Checks: ev.policy})
	}
	hermes := func(tool string) map[string]any {
		return map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": "/repo", "tool_name": tool, "tool_input": map[string]any{}}
	}
	for _, c := range []struct {
		name string
		got  policy.Decision
		rule string
	}{
		{"hermes single-underscore form", decide(hermesAdapter{}, "pre_tool_call", hermes("mcp_git_hub_create_issue")), "no-gh"},
		{"hermes overlapping servers, deny on the longer split", decide(hermesAdapter{}, "pre_tool_call", hermes("mcp_git_hub_list")), "no-gh"},
		{"hermes double-underscore form with a sanitized server", decide(hermesAdapter{}, "pre_tool_call", hermes("mcp__git_hub__list")), "no-gh"},
		{"hermes single-underscore other server", decide(hermesAdapter{}, "pre_tool_call", hermes("mcp_linear_save")), policy.RuleDefault},
		{"hermes unknown server", decide(hermesAdapter{}, "pre_tool_call", hermes("mcp_mystery_tool")), policy.RuleProtectUnmapped},
		{"hermes clamped name", decide(hermesAdapter{}, "pre_tool_call", hermes("mcp__linear__"+strings.Repeat("y", 51))), policy.RuleProtectUnmapped},
		{"cursor without a server", decide(cursorAdapter{}, "preToolUse", map[string]any{"conversation_id": "c1", "hook_event_name": "preToolUse", "cwd": "/repo", "tool_name": "MCP:create_issue", "tool_input": map[string]any{}}), policy.RuleProtectUnmapped},
		{"gemini without context", decide(geminiAdapter{}, "BeforeTool", map[string]any{"session_id": "s1", "hook_event_name": "BeforeTool", "cwd": "/repo", "tool_name": "mcp_github_x", "tool_input": map[string]any{}}), policy.RuleProtectUnmapped},
	} {
		wantEffect := policy.EffectDeny
		if c.rule == policy.RuleDefault {
			wantEffect = policy.EffectAllow
		}
		if c.got.Rule != c.rule || c.got.Effect != wantEffect || wantEffect == policy.EffectDeny && !c.got.Blocks() {
			t.Errorf("%s: %s by %s (enforced %v), want %s by %s even with onUndecidable allow", c.name, c.got.Effect, c.got.Rule, c.got.Enforced, wantEffect, c.rule)
		}
	}
}

func TestHermesOverlappingMCPServersCheckEverySplit(t *testing.T) {
	checks := hermesMCPChecks("mcp_git_hub_push", nil, []string{"git_hub", "git"})
	var tools []string
	for _, c := range checks {
		tools = append(tools, c.Tool)
	}
	if !reflect.DeepEqual(tools, []string{"mcp__git__hub_push", "mcp__git_hub__push"}) {
		t.Fatalf("checks %v: a deny on either split must apply", tools)
	}
	sub := policy.Subject{DefaultEffect: policy.EffectAllow, OnUndecidable: policy.EffectAllow, Enforcement: policy.ModeEnforce, Rules: []policy.Rule{
		{ID: "no-git-push", Effect: policy.EffectDeny, Match: "mcp__git__hub_push", Reason: "x"},
	}}
	if d := policy.Decide(sub, policy.Input{Checks: checks}); d.Rule != "no-git-push" || !d.Blocks() {
		t.Fatalf("decision %+v, want deny by no-git-push", d)
	}
}

func TestHermesMCPChecksKeepTheConfiguredServerName(t *testing.T) {
	tools := func(checks []mandate.ActionInput) []string {
		var out []string
		for _, c := range checks {
			out = append(out, c.Tool)
		}
		return out
	}
	if got := tools(hermesMCPChecks("mcp__git_hub__push", nil, []string{"git-hub"})); !reflect.DeepEqual(got, []string{"mcp__git_hub__push", "mcp__git-hub__push"}) {
		t.Errorf("checks %v: a rule on the configured name git-hub must match", got)
	}
	if got := tools(hermesMCPChecks("mcp__git_hub__push", nil, []string{"git-hub", "git.hub"})); !reflect.DeepEqual(got, []string{"mcp__git_hub__push", "mcp__git-hub__push", "mcp__git.hub__push", policy.ToolUnmapped}) {
		t.Errorf("checks %v: two servers sharing a sanitized name must also fail closed", got)
	}
	sub := policy.Subject{DefaultEffect: policy.EffectAllow, OnUndecidable: policy.EffectAllow, Enforcement: policy.ModeEnforce, Rules: []policy.Rule{
		{ID: "no-gh", Effect: policy.EffectDeny, Match: "mcp__git-hub__*", Reason: "x"},
	}}
	if d := policy.Decide(sub, policy.Input{Checks: hermesMCPChecks("mcp_git_hub_push", nil, []string{"git-hub"})}); d.Rule != "no-gh" || !d.Blocks() {
		t.Errorf("decision %+v, want deny by no-gh", d)
	}
}
