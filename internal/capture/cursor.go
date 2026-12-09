package capture

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessCursor    = "cursor"
	cursorMCPPrefix  = "MCP:"
	cursorPreToolUse = "preToolUse"
)

var (
	cursorEventTypes = map[string]string{
		"sessionStart":       "session.start",
		"sessionEnd":         "session.end",
		"beforeSubmitPrompt": "prompt.submit",
		cursorPreToolUse:     "tool.pre",
		"postToolUse":        "tool.post",
		"postToolUseFailure": "tool.fail",
		"subagentStop":       "subagent.stop",
		"stop":               "turn.end",
	}
	cursorPathKeys = []string{"file_path", "path", "target_file"}
)

type cursorHook struct {
	ConversationID string          `json:"conversation_id"`
	SessionID      string          `json:"session_id"`
	Event          string          `json:"hook_event_name"`
	Model          json.RawMessage `json:"model"`
	ModelID        json.RawMessage `json:"model_id"`
	WorkspaceRoots []string        `json:"workspace_roots"`
	CWD            string          `json:"cwd"`
	TranscriptPath *string         `json:"transcript_path"`
	ToolName       string          `json:"tool_name"`
	ToolUseID      string          `json:"tool_use_id"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolOutput     json.RawMessage `json:"tool_output"`
	MCPServerName  string          `json:"mcp_server_name"`
	Duration       *int64          `json:"duration"`
	FailureType    string          `json:"failure_type"`
	IsInterrupt    *bool           `json:"is_interrupt"`
	ErrorMessage   json.RawMessage `json:"error_message"`
	Prompt         json.RawMessage `json:"prompt"`
	Attachments    json.RawMessage `json:"attachments"`
	SubagentID     string          `json:"subagent_id"`
	SubagentType   string          `json:"subagent_type"`
	Task           json.RawMessage `json:"task"`
	Summary        json.RawMessage `json:"summary"`
	ModifiedFiles  []string        `json:"modified_files"`
	GrokEvent      string          `json:"hookEventName"`
}

func (h cursorHook) session() string {
	if h.ConversationID != "" {
		return h.ConversationID
	}
	return h.SessionID
}

func (h cursorHook) workdir(projectDir string) string {
	switch {
	case h.CWD != "":
		return h.CWD
	case len(h.WorkspaceRoots) > 0:
		return h.WorkspaceRoots[0]
	}
	return projectDir
}

func (h cursorHook) transcript() string {
	if h.TranscriptPath == nil {
		return ""
	}
	return *h.TranscriptPath
}

func (h cursorHook) outcome() string {
	switch {
	case h.Event == "postToolUse":
		return receipt.OutcomeOK
	case h.Event != "postToolUseFailure":
		return ""
	case h.IsInterrupt != nil && *h.IsInterrupt:
		return receipt.OutcomeInterrupted
	case h.FailureType == "permission_denied":
		return receipt.OutcomeDenied
	}
	return receipt.OutcomeError
}

type cursorAdapter struct{}

func (cursorAdapter) harness() string { return harnessCursor }

func (cursorAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h cursorHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Cursor hook payload: not a JSON object of the expected shape")
	}
	// Grok Build also runs Cursor hooks; skip only when its own hook records and decides the same event.
	if h.GrokEvent != "" && cfg.defersTo(harnessGrok, h.GrokEvent == grokPreToolUse || cfg.Event == cursorPreToolUse) {
		return event{}, ErrCursorFromGrok
	}
	session := h.session()
	if err := keys.ValidateSessionID(session); err != nil {
		return event{}, malformed("%v", err)
	}
	cwd := h.workdir(cfg.ProjectDir)
	if err := (claudeHook{Event: h.Event, CWD: cwd, ToolName: h.ToolName, ToolUseID: h.ToolUseID, AgentID: h.SubagentID, AgentType: h.SubagentType, DurationMS: h.Duration, TranscriptPath: h.transcript()}).validate(); err != nil {
		return event{}, err
	}
	if h.MCPServerName != "" && !namePattern.MatchString(h.MCPServerName) {
		return event{}, invalidField("mcp_server_name", h.MCPServerName)
	}
	if err := installedOn(cfg, h.Event); err != nil {
		return event{}, err
	}
	toolInput, err := decodeToolInput(h.ToolInput)
	if err != nil {
		return event{}, err
	}
	hookModel := cursorModel(h.ModelID, h.Model)
	ev := event{
		session:   session,
		cwd:       cwd,
		native:    h.Event,
		eventType: cursorEventTypes[h.Event],
		paths:     cursorPaths(h, toolInput),
		web:       webOf(h.ToolName, toolInput),
		content: []contentField{
			{"prompt", h.Prompt},
			{"attachments", h.Attachments},
			{"tool_input", h.ToolInput},
			{"tool_output", h.ToolOutput},
			{"error_message", h.ErrorMessage},
			{"task", h.Task},
			{"summary", h.Summary},
		},
		policy: cursorPolicyChecks(h, toolInput, cwd),
		ends:   h.Event == "sessionEnd",
		pre:    h.Event == cursorPreToolUse,
		model: func(_ Config, current receipt.Model) (receipt.Model, error) {
			if hookModel != "" {
				return receipt.Model{ID: hookModel, Source: receipt.ModelSourceHook}, nil
			}
			if current.ID != "" {
				return current, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	if h.SubagentID != "" {
		ev.agent = &receipt.Agent{ID: h.SubagentID, Type: h.SubagentType}
	}
	if h.ToolName != "" {
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: cursorToolKind(h.ToolName), UseID: h.ToolUseID, Outcome: h.outcome(), DurationMS: h.Duration, MCP: cursorMCP(h)}
	}
	return ev, nil
}

func (cursorAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	paths := cfg.Cursor
	paths.ProjectDir = projectDir
	return paths
}

func (cursorAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Cursor.Home, cfg.Cursor.CursorDir
}

func (cursorAdapter) usage(Config, event) (receipt.Counters, []string, string, error) {
	return receipt.Counters{}, nil, "", nil
}

func (cursorAdapter) lateUsage(Config) bool { return false }

func cursorModel(candidates ...json.RawMessage) string {
	for _, raw := range candidates {
		raw = bytes.TrimSpace(raw)
		var id string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &id) != nil {
			continue
		}
		if id != "" && validModel(id) == nil {
			return id
		}
	}
	return ""
}

func cursorToolKind(name string) string {
	switch {
	case name == "Shell":
		return "shell"
	case name == "Delete":
		return "edit"
	case strings.HasPrefix(name, cursorMCPPrefix):
		return "mcp"
	}
	return toolKind(name)
}

func cursorMCP(h cursorHook) *receipt.MCPTool {
	tool, ok := strings.CutPrefix(h.ToolName, cursorMCPPrefix)
	if !ok || h.MCPServerName == "" {
		return nil
	}
	return &receipt.MCPTool{Server: h.MCPServerName, Tool: tool}
}

var cursorTools = map[string]policyTool{
	"Shell":     {check: "Bash", cwd: "working_directory"},
	"Grep":      {check: "Grep"},
	"LS":        {check: "LS"},
	"Glob":      {check: "Glob"},
	"Task":      {check: "Task"},
	"TodoWrite": {},
	"Bash":      {check: "Bash", cwd: "working_directory"},
}

var cursorFileTools = map[string]string{"Read": "Read", "Write": "Write", "Edit": "Edit", "Delete": "Edit"}

func cursorPolicyChecks(h cursorHook, input map[string]any, cwd string) []mandate.ActionInput {
	if h.ToolName == "" {
		return nil
	}
	if m := cursorMCP(h); m != nil {
		return []mandate.ActionInput{{Tool: "mcp__" + m.Server + "__" + m.Tool, Input: input}}
	}
	if strings.HasPrefix(h.ToolName, cursorMCPPrefix) {
		return []mandate.ActionInput{{Tool: policy.ToolUnmapped, Input: input}}
	}
	check, ok := cursorFileTools[h.ToolName]
	if !ok {
		return []mandate.ActionInput{policyCheck(cursorTools, h.ToolName, input, cwd)}
	}
	return fileChecks(check, input, cursorPathKeys)
}

func cursorPaths(h cursorHook, input map[string]any) []pathRef {
	var paths []pathRef
	if kind := cursorToolKind(h.ToolName); kind == "edit" || kind == "read" {
		for _, key := range cursorPathKeys {
			if p, ok := input[key].(string); ok {
				paths = append(paths, pathRef{field: "tool_input." + key, value: p})
			}
		}
	}
	for _, p := range h.ModifiedFiles {
		paths = append(paths, pathRef{field: "modified_files", value: p})
	}
	return paths
}
