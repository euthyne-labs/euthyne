package capture

import (
	"bytes"
	"encoding/json"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessCopilot    = "copilot"
	copilotPreToolUse = "preToolUse"
)

var (
	copilotEventTypes = map[string]string{
		"sessionStart":        "session.start",
		"sessionEnd":          "session.end",
		"userPromptSubmitted": "prompt.submit",
		copilotPreToolUse:     "tool.pre",
		"postToolUse":         "tool.post",
		"postToolUseFailure":  "tool.fail",
		"subagentStart":       "subagent.start",
		"subagentStop":        "subagent.stop",
		"agentStop":           "turn.end",
	}
	copilotToolKinds = map[string]string{
		"bash": "shell", "powershell": "shell",
		"edit": "edit", "create": "edit", "str_replace_editor": "edit", "apply_patch": "edit",
		"view": "read",
		"grep": "search", "rg": "search", "glob": "search",
		"web_fetch": "web", "web_search": "web",
		"task": "subagent",
	}
)

var copilotTools = map[string]policyTool{
	"bash":               {check: "Bash"},
	"powershell":         {check: "PowerShell"},
	"view":               {check: "Read", keys: map[string]string{"path": "file_path"}},
	"create":             {check: "Write", keys: map[string]string{"path": "file_path"}},
	"edit":               {check: "Edit", keys: map[string]string{"path": "file_path"}},
	"str_replace_editor": {check: "Edit", keys: map[string]string{"path": "file_path"}},
	"glob":               {check: "Glob"},
	"grep":               {check: "Grep"},
	"web_fetch":          {check: "WebFetch"},
	"web_search":         {check: "WebSearch"},
	"rg":                 {check: "Grep"},
	"task":               {check: "Task"},
	"write_bash":         {check: "Bash", keys: map[string]string{"input": "stdin"}},
	"read_bash":          {},
	"stop_bash":          {},
	"list_bash":          {},
	"ask_user":           {},
	"report_intent":      {},
	"update_todo":        {},
	"Bash":               {},
	"PowerShell":         {},
	"Read":               {},
	"Write":              {},
	"Edit":               {},
	"MultiEdit":          {},
	"Glob":               {},
	"Grep":               {},
	"WebFetch":           {},
	"WebSearch":          {},
	"Task":               {},
}

type copilotHook struct {
	SessionID      string          `json:"sessionId"`
	CWD            string          `json:"cwd"`
	TranscriptPath string          `json:"transcriptPath"`
	InitialPrompt  json.RawMessage `json:"initialPrompt"`
	Prompt         json.RawMessage `json:"prompt"`
	Reason         json.RawMessage `json:"reason"`
	ToolName       string          `json:"toolName"`
	ToolArgs       json.RawMessage `json:"toolArgs"`
	ToolResult     json.RawMessage `json:"toolResult"`
	Error          json.RawMessage `json:"error"`
	Response       json.RawMessage `json:"response"`
	AgentID        string          `json:"agentId"`
	AgentType      string          `json:"agentType"`
}

type copilotAdapter struct{}

func (copilotAdapter) harness() string { return harnessCopilot }

func (copilotAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h copilotHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Copilot CLI hook payload: not a JSON object of the expected shape")
	}
	if err := keys.ValidateSessionID(h.SessionID); err != nil {
		return event{}, malformed("%v", err)
	}
	if err := (claudeHook{Event: cfg.Event, CWD: h.CWD, ToolName: h.ToolName, AgentID: h.AgentID, AgentType: h.AgentType, TranscriptPath: h.TranscriptPath}).validate(); err != nil {
		return event{}, err
	}
	toolInput, err := copilotToolArgs(h.ToolArgs)
	if err != nil {
		return event{}, err
	}
	ev := event{
		session:    h.SessionID,
		cwd:        h.CWD,
		native:     cfg.Event,
		eventType:  copilotEventTypes[cfg.Event],
		transcript: h.TranscriptPath,
		paths:      copilotPaths(toolInput),
		content: []contentField{
			{"prompt", h.Prompt},
			{"initial_prompt", h.InitialPrompt},
			{"tool_input", h.ToolArgs},
			{"tool_response", h.ToolResult},
			{"error", h.Error},
			{"reason", h.Reason},
			{"last_assistant_message", h.Response},
		},
		checks: []mandate.ActionInput{{Tool: h.ToolName, Input: toolInput}},
		policy: copilotPolicyChecks(h.ToolName, toolInput, h.CWD),
		ends:   cfg.Event == "sessionEnd",
		pre:    cfg.Event == copilotPreToolUse,
		model: func(_ Config, current receipt.Model) (receipt.Model, error) {
			if current.ID != "" {
				return current, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	if h.AgentID != "" {
		ev.agent = &receipt.Agent{ID: h.AgentID, Type: h.AgentType}
	}
	if h.ToolName != "" {
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: copilotToolKind(h.ToolName), Outcome: copilotOutcome(cfg.Event), MCP: mcpTool(h.ToolName)}
	}
	return ev, nil
}

func (copilotAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	paths := cfg.Copilot
	paths.ProjectDir = projectDir
	return paths
}

func (copilotAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Copilot.Home, cfg.Copilot.CopilotHome
}

func (copilotAdapter) usage(Config, event) (receipt.Counters, []string, string, error) {
	return receipt.Counters{}, nil, "", nil
}

func (copilotAdapter) lateUsage(Config) bool { return false }

func copilotToolArgs(raw json.RawMessage) (map[string]any, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return nil, malformed("decode toolArgs: not a JSON string")
		}
		var fields map[string]any
		if json.Unmarshal([]byte(encoded), &fields) != nil {
			return nil, nil
		}
		return fields, nil
	}
	return decodeToolInput(raw)
}

func copilotPolicyChecks(tool string, input map[string]any, cwd string) []mandate.ActionInput {
	if tool != "apply_patch" {
		return []mandate.ActionInput{policyCheck(copilotTools, tool, input, cwd)}
	}
	var patch string
	for _, key := range []string{"input", "patch", "command"} {
		if p, ok := input[key].(string); ok && p != "" {
			patch = p
			break
		}
	}
	var checks []mandate.ActionInput
	for _, p := range patchPaths(patch, cwd, "tool_input") {
		in := mandate.ActionInput{Tool: "Edit", Input: map[string]any{}}
		if p.value != "" {
			in.Input["file_path"] = p.value
		}
		checks = append(checks, in)
	}
	if len(checks) == 0 {
		checks = append(checks, mandate.ActionInput{Tool: "Edit", Input: map[string]any{}})
	}
	return checks
}

func copilotToolKind(name string) string {
	if kind, ok := copilotToolKinds[name]; ok {
		return kind
	}
	return toolKind(name)
}

func copilotOutcome(event string) string {
	switch event {
	case "postToolUse":
		return receipt.OutcomeOK
	case "postToolUseFailure":
		return receipt.OutcomeError
	}
	return ""
}

func copilotPaths(fields map[string]any) []pathRef {
	if p, ok := fields["path"].(string); ok {
		return []pathRef{{field: "tool_input.path", value: p}}
	}
	return claudePaths(fields)
}
