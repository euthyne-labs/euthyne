package capture

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessGrok         = "grok-build"
	HarnessGrok         = harnessGrok
	UsageSourceGrok     = "grok_usage"
	grokUsageName       = "usage.json"
	maxGrokUsageBytes   = 4 << 20
	grokTicksPerMicro   = 10_000
	grokStopEvent       = "stop"
	grokTeardownStop    = "shutdown"
	grokTeardownChannel = "channel_closed"
	grokPreToolUse      = "pre_tool_use"
)

var grokEventTypes = map[string]string{
	"SessionStart":       "session.start",
	"SessionEnd":         "session.end",
	"UserPromptSubmit":   "prompt.submit",
	eventPreToolUse:      "tool.pre",
	"PostToolUse":        "tool.post",
	"PostToolUseFailure": "tool.fail",
	"PermissionDenied":   "permission.decision",
	"SubagentStart":      "subagent.start",
	"SubagentStop":       "subagent.stop",
	"Stop":               "turn.end",
	"StopFailure":        "turn.end",
	"StopCancelled":      "turn.end",
}

var grokTools = map[string]policyTool{
	"run_terminal_command":           {check: "Bash", kind: "shell"},
	"monitor":                        {check: "Bash", kind: "shell"},
	"write":                          {check: "Write", kind: "edit"},
	"search_replace":                 {check: "Edit", kind: "edit"},
	"hashline_edit":                  {check: "Edit", kind: "edit"},
	"read_file":                      {check: "Read", kind: "read", keys: map[string]string{"target_file": "file_path"}},
	"grep":                           {check: "Grep", kind: "search"},
	"list_dir":                       {check: "LS", kind: "search", keys: map[string]string{"target_directory": "path"}},
	"web_fetch":                      {check: "WebFetch", kind: "web"},
	"web_search":                     {check: "WebSearch", kind: "web"},
	"spawn_subagent":                 {check: "Task", kind: "subagent"},
	"todo_write":                     {check: "TodoWrite", kind: "other"},
	"ask_user_question":              {check: "AskUserQuestion", kind: "other"},
	"enter_plan_mode":                {check: "EnterPlanMode", kind: "other"},
	"exit_plan_mode":                 {check: "ExitPlanMode", kind: "other"},
	"search_tool":                    {check: "ToolSearch", kind: "search"},
	"get_command_or_subagent_output": {check: "TaskOutput", kind: "other"},
	"get_terminal_command_output":    {check: "BashOutput", kind: "other"},
	"kill_command_or_subagent":       {check: "KillShell", kind: "other"},
	"kill_terminal_command":          {check: "KillShell", kind: "other"},
}

type grokHook struct {
	SessionID            string          `json:"sessionId"`
	CWD                  string          `json:"cwd"`
	Event                string          `json:"hookEventName"`
	TranscriptPath       string          `json:"transcriptPath"`
	PermissionMode       string          `json:"permissionMode"`
	ToolName             string          `json:"toolName"`
	ToolUseID            string          `json:"toolUseId"`
	ToolInput            json.RawMessage `json:"toolInput"`
	ToolResult           json.RawMessage `json:"toolResult"`
	Error                json.RawMessage `json:"error"`
	Prompt               json.RawMessage `json:"prompt"`
	Reason               json.RawMessage `json:"reason"`
	LastAssistantMessage json.RawMessage `json:"lastAssistantMessage"`
	DurationMS           *int64          `json:"durationMs"`
	SubagentID           string          `json:"subagentId"`
	SubagentType         string          `json:"subagentType"`
}

func grokEventName(snake string) string {
	var b strings.Builder
	for _, part := range strings.Split(snake, "_") {
		if part == "" {
			return ""
		}
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

func GrokTeardown(raw []byte) bool {
	var h struct {
		Event  string `json:"hookEventName"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return false
	}
	return h.Event == grokStopEvent && (h.Reason == grokTeardownStop || h.Reason == grokTeardownChannel)
}

type grokAdapter struct{}

func (grokAdapter) harness() string { return harnessGrok }

func (grokAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h grokHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Grok Build hook payload: not a JSON object of the expected shape")
	}
	if err := keys.ValidateSessionID(h.SessionID); err != nil {
		return event{}, malformed("%v", err)
	}
	native := grokEventName(h.Event)
	if err := (claudeHook{Event: native, CWD: h.CWD, ToolName: h.ToolName, ToolUseID: h.ToolUseID, AgentID: h.SubagentID, AgentType: h.SubagentType, PermissionMode: h.PermissionMode, DurationMS: h.DurationMS, TranscriptPath: h.TranscriptPath}).validate(); err != nil {
		return event{}, err
	}
	if err := installedOn(cfg, native); err != nil {
		return event{}, err
	}
	toolInput, err := decodeToolInput(h.ToolInput)
	if err != nil {
		return event{}, err
	}
	tool, known := grokTools[h.ToolName]
	check := grokCheckInput(h.ToolName, tool, known, toolInput)
	ev := event{
		session:    h.SessionID,
		cwd:        h.CWD,
		native:     native,
		eventType:  grokEventTypes[native],
		mode:       h.PermissionMode,
		transcript: h.TranscriptPath,
		paths:      grokPaths(tool, toolInput),
		web:        webOf(check.Tool, check.Input),
		content: []contentField{
			{"prompt", h.Prompt},
			{"tool_input", h.ToolInput},
			{"tool_response", h.ToolResult},
			{"error", h.Error},
			{"reason", h.Reason},
			{"last_assistant_message", h.LastAssistantMessage},
		},
		ends: native == "SessionEnd",
		pre:  native == eventPreToolUse,
		model: func(cfg Config, current receipt.Model) (receipt.Model, error) {
			if current.ID != "" && current.Source != receipt.ModelSourceUnknown {
				return current, nil
			}
			if u, ok := grokUsage(h.TranscriptPath, cfg.Grok.GrokHome); ok && u.Session.PrimaryModelID != "" && validModel(u.Session.PrimaryModelID) == nil {
				return receipt.Model{ID: u.Session.PrimaryModelID, Source: receipt.ModelSourceTranscript}, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	if h.ToolName != "" {
		check.Mode, check.Denied = h.PermissionMode, native == "PermissionDenied"
		ev.checks = []mandate.ActionInput{check}
		ev.policy = []mandate.ActionInput{grokPolicyCheck(h.ToolName, toolInput)}
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: grokToolKind(h.ToolName, tool, known), UseID: h.ToolUseID, Outcome: grokOutcome(native), DurationMS: h.DurationMS, MCP: grokMCP(h.ToolName)}
	}
	switch {
	case h.SubagentID != "":
		ev.agent = &receipt.Agent{ID: h.SubagentID, Type: h.SubagentType}
	case h.SubagentType != "":
		ev.agent = &receipt.Agent{ID: h.SessionID, Type: h.SubagentType}
	}
	return ev, nil
}

func grokOutcome(native string) string {
	switch native {
	case "PostToolUse":
		return receipt.OutcomeOK
	case "PostToolUseFailure":
		return receipt.OutcomeError
	case "PermissionDenied":
		return receipt.OutcomeDenied
	}
	return ""
}

func grokMCP(name string) *receipt.MCPTool {
	if strings.HasPrefix(name, "mcp__") {
		return mcpTool(name)
	}
	server, tool, ok := strings.Cut(name, "__")
	if !ok || server == "" || tool == "" {
		return nil
	}
	return &receipt.MCPTool{Server: server, Tool: tool}
}

func grokToolKind(name string, tool policyTool, known bool) string {
	switch {
	case known:
		return tool.kind
	case grokMCP(name) != nil:
		return "mcp"
	}
	return toolKind(name)
}

func grokCheckInput(name string, tool policyTool, known bool, input map[string]any) mandate.ActionInput {
	if !known {
		if m := grokMCP(name); m != nil {
			return mandate.ActionInput{Tool: "mcp__" + m.Server + "__" + m.Tool, Input: input}
		}
		return mandate.ActionInput{Tool: name, Input: input}
	}
	return mandate.ActionInput{Tool: tool.check, Input: tool.input(input)}
}

func grokPolicyCheck(name string, input map[string]any) mandate.ActionInput {
	tool, known := grokTools[name]
	if !known && grokMCP(name) == nil || name == "grep" {
		return mandate.ActionInput{Tool: policy.ToolUnmapped, Input: input}
	}
	return grokCheckInput(name, tool, known, input)
}

func grokPaths(tool policyTool, input map[string]any) []pathRef {
	key := "file_path"
	for from, to := range tool.keys {
		if to == key {
			key = from
		}
	}
	if p, ok := input[key].(string); ok {
		return []pathRef{{field: "tool_input." + key, value: p}}
	}
	return nil
}

func (grokAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	paths := cfg.Grok
	paths.ProjectDir = projectDir
	return paths
}

func (grokAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Grok.Home, cfg.Grok.GrokHome
}

func (grokAdapter) usage(cfg Config, ev event) (receipt.Counters, []string, string, error) {
	if ev.agent != nil {
		return receipt.Counters{}, nil, "", nil
	}
	u, ok := grokUsage(ev.transcript, cfg.Grok.GrokHome)
	if !ok {
		return receipt.Counters{}, nil, "", nil
	}
	s := u.Session
	if s.InputTokens < 0 || s.OutputTokens < 0 || s.CachedReadTokens < 0 || s.CacheCreationTokens < 0 || s.ModelCalls < 0 || s.CostUSDTicks < 0 {
		return receipt.Counters{}, nil, "", nil
	}
	total := receipt.Counters{
		TokensIn:         max(s.InputTokens-s.CachedReadTokens-s.CacheCreationTokens, 0),
		TokensOut:        s.OutputTokens,
		TokensCacheRead:  s.CachedReadTokens,
		TokensCacheWrite: s.CacheCreationTokens,
		CostMicros:       s.CostUSDTicks / grokTicksPerMicro,
		Requests:         s.ModelCalls,
	}
	if total.IsZero() {
		return receipt.Counters{}, nil, "", nil
	}
	var models []string
	if s.PrimaryModelID != "" && validModel(s.PrimaryModelID) == nil {
		models = []string{s.PrimaryModelID}
	}
	return total, models, UsageSourceGrok, nil
}

func (grokAdapter) lateUsage(Config) bool { return false }

type grokUsageFile struct {
	Session struct {
		InputTokens         int64  `json:"inputTokens"`
		OutputTokens        int64  `json:"outputTokens"`
		CachedReadTokens    int64  `json:"cachedReadTokens"`
		CacheCreationTokens int64  `json:"cacheCreationTokens"`
		ModelCalls          int64  `json:"modelCalls"`
		CostUSDTicks        int64  `json:"costUsdTicks"`
		PrimaryModelID      string `json:"primaryModelId"`
	} `json:"session"`
}

func grokUsage(transcript, grokHome string) (grokUsageFile, bool) {
	if transcript == "" || grokHome == "" || !filepath.IsAbs(transcript) {
		return grokUsageFile{}, false
	}
	path := filepath.Join(filepath.Dir(filepath.Clean(transcript)), grokUsageName)
	if !within(filepath.Join(grokHome, "sessions"), path) {
		return grokUsageFile{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return grokUsageFile{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxGrokUsageBytes {
		return grokUsageFile{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxGrokUsageBytes))
	if err != nil && !errors.Is(err, io.EOF) {
		return grokUsageFile{}, false
	}
	var u grokUsageFile
	if json.Unmarshal(raw, &u) != nil {
		return grokUsageFile{}, false
	}
	return u, true
}
