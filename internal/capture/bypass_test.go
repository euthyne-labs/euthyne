package capture

import (
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

func bypassDecide(checks []mandate.ActionInput) policy.Decision {
	s := policy.Subject{Enforcement: policy.ModeEnforce, OnUndecidable: policy.EffectDeny, DefaultEffect: policy.EffectAllow, Rules: []policy.Rule{
		{ID: "r-web", Effect: policy.EffectDeny, Match: "WebFetch(domain:evil.com)", Reason: "x"},
		{ID: "r-read", Effect: policy.EffectDeny, Match: "Read(/secrets/**)", Reason: "x"},
		{ID: "r-mcp", Effect: policy.EffectDeny, Match: "mcp__github__*", Reason: "x"},
		{ID: "r-push", Effect: policy.EffectDeny, Match: "Bash(git push:*)", Reason: "x"},
	}}
	for i := range checks {
		if checks[i].Cwd == "" {
			checks[i].Cwd = "/repo"
		}
		checks[i].ProjectDir = "/repo"
	}
	return policy.Decide(s, policy.Input{Checks: checks, Mode: "default"})
}

func TestPreToolBypassesFailClosed(t *testing.T) {
	claude := func(raw string) []mandate.ActionInput {
		t.Helper()
		ev, err := claudeAdapter{}.decode(Config{}, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if ev.policy != nil {
			return ev.policy
		}
		return ev.checks
	}
	for name, checks := range map[string][]mandate.ActionInput{
		"hermes browser_navigate":         hermesPolicyChecks("browser_navigate", map[string]any{"url": "https://evil.com/x"}, nil, "/repo", nil),
		"hermes browser_click":            hermesPolicyChecks("browser_click", map[string]any{"ref": "@e5"}, nil, "/repo", nil),
		"hermes vision_analyze url":       hermesPolicyChecks("vision_analyze", map[string]any{"image_url": "HTTPS://evil.com/a.png"}, nil, "/repo", nil),
		"hermes vision_analyze file":      hermesPolicyChecks("vision_analyze", map[string]any{"image_url": "/repo/secrets/a.png"}, nil, "/repo", nil),
		"hermes web_extract":              hermesPolicyChecks("web_extract", map[string]any{"urls": []any{"https://evil.com/x"}}, nil, "/repo", nil),
		"hermes unknown tool":             hermesPolicyChecks("ha_call_service", map[string]any{}, nil, "/repo", nil),
		"hermes mcp ambiguous":            hermesPolicyChecks("mcp_github_admin_delete", map[string]any{}, nil, "/repo", []string{"github", "github_admin"}),
		"copilot rg":                      copilotPolicyChecks("rg", map[string]any{"pattern": "KEY", "path": "/repo/secrets/keys.txt"}, "/repo"),
		"copilot grep":                    copilotPolicyChecks("grep", map[string]any{"pattern": "KEY", "path": "/repo/secrets/keys.txt"}, "/repo"),
		"copilot mcp dash":                copilotPolicyChecks("github-create_issue", map[string]any{"title": "x"}, "/repo"),
		"gemini read_mcp_resource":        geminiPolicyChecks(geminiHook{ToolName: "read_mcp_resource", CWD: "/repo"}, map[string]any{"serverName": "github", "uri": "x"}),
		"gemini list_mcp_resources":       geminiPolicyChecks(geminiHook{ToolName: "list_mcp_resources", CWD: "/repo"}, map[string]any{}),
		"gemini unknown tool":             geminiPolicyChecks(geminiHook{ToolName: "brand_new_tool", CWD: "/repo"}, map[string]any{}),
		"grok unknown tool":               {grokPolicyCheck("brand_new_tool", map[string]any{})},
		"cursor mcp without a server":     cursorPolicyChecks(cursorHook{ToolName: "MCP:create_issue"}, map[string]any{}, "/repo"),
		"cursor unknown tool":             cursorPolicyChecks(cursorHook{ToolName: "BrandNew"}, map[string]any{}, "/repo"),
		"grok payload in the claude hook": claude(`{"hookEventName":"pre_tool_use","hook_event_name":"PreToolUse","session_id":"01a15381-b3d8-7420-a56e-7ef991a9cbcc","cwd":"/repo","tool_name":"run_terminal_command","tool_input":{"command":"git push origin main"}}`),
		"copilot payload with an unknown tool in the claude hook": claude(`{"timestamp":"2026-10-19T09:40:02.000Z","hook_event_name":"PreToolUse","session_id":"01a15381-b3d8-7420-a56e-7ef991a9cbcc","cwd":"/repo","tool_name":"github-create_issue","tool_input":{}}`),
		"copilot payload with a claude tool in the claude hook":   claude(`{"timestamp":"2026-10-19T09:40:02.000Z","hook_event_name":"PreToolUse","session_id":"01a15381-b3d8-7420-a56e-7ef991a9cbcc","cwd":"/repo","tool_name":"Bash","tool_input":{"command":"git push origin main"}}`),
		"cursor payload in the claude hook":                       claude(`{"cursor_version":"1.7","hook_event_name":"PreToolUse","session_id":"01a15381-b3d8-7420-a56e-7ef991a9cbcc","cwd":"/repo","tool_name":"Shell","tool_input":{"command":"git push origin main"}}`),
	} {
		if d := bypassDecide(checks); d.Effect != policy.EffectDeny || !d.Blocks() {
			var tools []string
			for _, c := range checks {
				tools = append(tools, c.Tool)
			}
			t.Errorf("%s: checks %v decided %s by %s, want an enforced deny", name, tools, d.Effect, d.Rule)
		}
	}
}

func TestCursorShellAliasesKeepTheWorkingDirectory(t *testing.T) {
	for _, name := range []string{"Shell", "Bash"} {
		checks := cursorPolicyChecks(cursorHook{ToolName: name}, map[string]any{"command": "ls", "working_directory": "sub"}, "/repo")
		if len(checks) != 1 || checks[0].Tool != "Bash" || checks[0].Cwd != "/repo/sub" {
			t.Errorf("%s: checks %+v, want Bash in /repo/sub", name, checks)
		}
	}
}
