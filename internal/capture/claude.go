package capture

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessClaudeCode = "claude-code"
	eventPreToolUse   = "PreToolUse"
)

type claudeAdapter struct{}

func (claudeAdapter) harness() string { return harnessClaudeCode }

func (claudeAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h claudeHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Claude Code hook payload: not a JSON object of the expected shape")
	}
	// Cursor and Grok Build also run Claude Code hooks; skip only when their own hook records the same event.
	pre := h.Event == eventPreToolUse
	if h.CursorVersion != "" && cfg.defersTo(harnessCursor, pre) {
		return event{}, ErrFromCursor
	}
	if h.GrokEvent != "" && cfg.defersTo(harnessGrok, pre) {
		return event{}, ErrFromGrok
	}
	// Copilot CLI's payloads carry a string timestamp Claude Code never sends.
	if len(h.Timestamp) > 0 && h.Timestamp[0] == '"' && cfg.defersTo(harnessCopilot, pre) {
		return event{}, ErrFromCopilot
	}
	if err := keys.ValidateSessionID(h.SessionID); err != nil {
		return event{}, malformed("%v", err)
	}
	if err := h.validate(); err != nil {
		return event{}, err
	}
	toolInput, err := decodeToolInput(h.ToolInput)
	if err != nil {
		return event{}, err
	}
	ev := event{
		session:    h.SessionID,
		cwd:        h.CWD,
		native:     h.Event,
		eventType:  eventTypes[h.Event],
		mode:       h.PermissionMode,
		transcript: h.TranscriptPath,
		paths:      claudePaths(toolInput),
		web:        webOf(h.ToolName, toolInput),
		content:    h.contentFields(),
		checks:     []mandate.ActionInput{{Tool: h.ToolName, Input: toolInput, Mode: h.PermissionMode, Denied: h.Event == "PermissionDenied"}},
		ends:       h.Event == "SessionEnd",
		pre:        h.Event == eventPreToolUse,
		model: func(cfg Config, current receipt.Model) (receipt.Model, error) {
			model, err := nextModel(current, h)
			if err != nil || model.Source != receipt.ModelSourceUnknown {
				return model, err
			}
			if m := transcriptModel(h.TranscriptPath, cfg.Claude.UserDir); m != "" {
				return receipt.Model{ID: m, Source: receipt.ModelSourceTranscript}, nil
			}
			return model, nil
		},
	}
	if h.AgentID != "" {
		ev.agent = &receipt.Agent{ID: h.AgentID, Type: h.AgentType}
	}
	if h.ToolName != "" {
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: toolKind(h.ToolName), UseID: h.ToolUseID, Outcome: h.outcomeOf(), DurationMS: h.DurationMS, MCP: mcpTool(h.ToolName)}
		ev.policy = foreignPolicyChecks(h, toolInput)
	}
	return ev, nil
}

func foreignPolicyChecks(h claudeHook, input map[string]any) []mandate.ActionInput {
	switch {
	case h.CursorVersion != "":
		return cursorPolicyChecks(cursorHook{ToolName: h.ToolName}, input, h.CWD)
	case h.GrokEvent != "":
		return []mandate.ActionInput{grokPolicyCheck(h.ToolName, input)}
	case len(h.Timestamp) > 0 && h.Timestamp[0] == '"':
		return copilotPolicyChecks(h.ToolName, input, h.CWD)
	}
	return nil
}

func (claudeAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	paths := cfg.Claude
	paths.ProjectDir = projectDir
	return paths
}

func (claudeAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Claude.Home, cfg.Claude.UserDir
}

func (claudeAdapter) usage(cfg Config, ev event) (receipt.Counters, []string, string, error) {
	return cfg.usage().Effective(ev.session)
}

func (claudeAdapter) lateUsage(cfg Config) bool {
	return cfg.Trusted.OTel != nil
}

type claudeHook struct {
	SessionID            string          `json:"session_id"`
	CWD                  string          `json:"cwd"`
	Event                string          `json:"hook_event_name"`
	TranscriptPath       string          `json:"transcript_path"`
	PermissionMode       string          `json:"permission_mode"`
	IsInterrupt          *bool           `json:"is_interrupt"`
	Reason               json.RawMessage `json:"reason"`
	Model                json.RawMessage `json:"model"`
	ToModel              json.RawMessage `json:"to_model"`
	ToolName             string          `json:"tool_name"`
	ToolUseID            string          `json:"tool_use_id"`
	DurationMS           *int64          `json:"duration_ms"`
	ToolInput            json.RawMessage `json:"tool_input"`
	ToolResponse         json.RawMessage `json:"tool_response"`
	Prompt               json.RawMessage `json:"prompt"`
	Error                json.RawMessage `json:"error"`
	LastAssistantMessage json.RawMessage `json:"last_assistant_message"`
	AgentID              string          `json:"agent_id"`
	AgentType            string          `json:"agent_type"`
	CursorVersion        string          `json:"cursor_version"`
	Timestamp            json.RawMessage `json:"timestamp"`
	GrokEvent            string          `json:"hookEventName"`
}

func (h claudeHook) contentFields() []contentField {
	return []contentField{
		{"prompt", h.Prompt},
		{"tool_input", h.ToolInput},
		{"tool_response", h.ToolResponse},
		{"error", h.Error},
		{"reason", h.Reason},
		{"last_assistant_message", h.LastAssistantMessage},
	}
}

var eventTypes = map[string]string{
	"SessionStart":       "session.start",
	"SessionEnd":         "session.end",
	"UserPromptSubmit":   "prompt.submit",
	eventPreToolUse:      "tool.pre",
	"PostToolUse":        "tool.post",
	"PostToolUseFailure": "tool.fail",
	"PermissionRequest":  "permission.decision",
	"PermissionDenied":   "permission.decision",
	"SubagentStart":      "subagent.start",
	"SubagentStop":       "subagent.stop",
	"Stop":               "turn.end",
	eventUsageSummary:    "model.usage",
}

func toolKind(name string) string {
	switch {
	case name == "Bash" || name == "PowerShell":
		return "shell"
	case name == "Edit" || name == "Write" || name == "MultiEdit" || name == "NotebookEdit":
		return "edit"
	case name == "Read" || name == "NotebookRead":
		return "read"
	case name == "Grep" || name == "Glob" || name == "LS" || name == "ToolSearch":
		return "search"
	case name == "WebFetch" || name == "WebSearch":
		return "web"
	case strings.HasPrefix(name, "mcp__"):
		return "mcp"
	case name == "Task" || name == "Agent":
		return "subagent"
	}
	return "other"
}

func mcpTool(name string) *receipt.MCPTool {
	rest, ok := strings.CutPrefix(name, "mcp__")
	if !ok {
		return nil
	}
	server, tool, _ := strings.Cut(rest, "__")
	if server == "" {
		return nil
	}
	return &receipt.MCPTool{Server: server, Tool: tool}
}

type webAccess struct {
	web     *receipt.Web
	field   string
	value   string
	hasData bool
}

func webOf(tool string, input map[string]any) webAccess {
	switch tool {
	case "WebFetch":
		u, _ := input["url"].(string)
		return webAccess{web: &receipt.Web{Kind: "fetch", Domain: mandate.WebDomain(u)}, field: "web_url", value: u, hasData: u != ""}
	case "WebSearch":
		q, _ := input["query"].(string)
		return webAccess{web: &receipt.Web{Kind: "search"}, field: "web_query", value: q, hasData: q != ""}
	}
	return webAccess{}
}

func (h claudeHook) outcome() string {
	switch h.Event {
	case "PostToolUse":
		return receipt.OutcomeOK
	case "PostToolUseFailure":
		return receipt.OutcomeError
	case "PermissionDenied":
		return receipt.OutcomeDenied
	}
	return ""
}

func (h claudeHook) outcomeOf() string {
	if h.Event == "PostToolUseFailure" && h.IsInterrupt != nil && *h.IsInterrupt {
		return receipt.OutcomeInterrupted
	}
	return h.outcome()
}

func nextModel(current receipt.Model, h claudeHook) (receipt.Model, error) {
	for _, raw := range []json.RawMessage{h.ToModel, h.Model} {
		id, err := modelID(raw)
		if err != nil {
			return receipt.Model{}, err
		}
		if id != "" {
			if err := validModel(id); err != nil {
				return receipt.Model{}, err
			}
			return receipt.Model{ID: id, Source: receipt.ModelSourceHook}, nil
		}
	}
	if current.ID != "" {
		return current, nil
	}
	return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
}

func modelID(raw json.RawMessage) (string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", malformed("decode model: not a JSON string")
		}
		return s, nil
	}
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", malformed("decode model: not a JSON object with an id")
	}
	return obj.ID, nil
}

func decodeToolInput(toolInput json.RawMessage) (map[string]any, error) {
	toolInput = bytes.TrimSpace(toolInput)
	if len(toolInput) == 0 || toolInput[0] != '{' {
		return nil, nil
	}
	var fields map[string]any
	if err := json.Unmarshal(toolInput, &fields); err != nil {
		return nil, malformed("decode tool_input: not a JSON object")
	}
	return fields, nil
}

func claudePaths(fields map[string]any) []pathRef {
	var paths []pathRef
	for _, key := range []string{"file_path", "notebook_path"} {
		if p, ok := fields[key].(string); ok {
			paths = append(paths, pathRef{field: "tool_input." + key, value: p})
		}
	}
	return paths
}

func repoFile(p, cwd string, repo repoState) (receipt.File, bool, error) {
	if p == "" {
		return receipt.File{}, false, nil
	}
	abs := p
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(cwd, abs)
	}
	abs = filepath.Clean(abs)
	resolved, err := filepath.EvalSymlinks(abs)
	switch {
	case err == nil:
		abs = resolved
	case !errors.Is(err, fs.ErrNotExist):
		return receipt.File{}, false, fmt.Errorf("resolve touched file: %w", err)
	}
	rel, err := filepath.Rel(repo.Root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return receipt.File{}, false, nil
	}
	if err := validPath(rel); err != nil {
		return receipt.File{}, false, err
	}
	blob, err := blobSHA(abs)
	if err != nil {
		return receipt.File{}, false, err
	}
	return receipt.File{Path: filepath.ToSlash(rel), Blob: blob}, true, nil
}
