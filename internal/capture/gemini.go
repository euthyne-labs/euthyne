package capture

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessGemini        = "gemini-cli"
	UsageSourceGeminiLog = "gemini_chat"
	geminiChatScanLimit  = 64 << 20
	geminiBeforeTool     = "BeforeTool"
)

var (
	geminiEventTypes = map[string]string{
		"SessionStart":   "session.start",
		"SessionEnd":     "session.end",
		"BeforeAgent":    "prompt.submit",
		geminiBeforeTool: "tool.pre",
		"AfterTool":      "tool.post",
		"AfterAgent":     "turn.end",
	}
	geminiTools = map[string]policyTool{
		"run_shell_command": {check: "Bash", cwd: "dir_path"},
		"write_file":        {check: "Write"},
		"replace":           {check: "Edit"},
		"read_file":         {check: "Read"},
		"glob":              {check: "Glob", keys: map[string]string{"dir_path": "path"}},
		"grep_search":       {check: "Grep", keys: map[string]string{"dir_path": "path"}},
		"list_directory":    {check: "LS", keys: map[string]string{"dir_path": "path"}},
		"google_web_search": {check: "WebSearch"},
		"save_memory":       {},
		"write_todos":       {},
		"ask_user":          {},
		"activate_skill":    {},
		"get_internal_docs": {},
		"exit_plan_mode":    {},
		"enter_plan_mode":   {},
		"invoke_agent":      {},
	}
	geminiURL        = regexp.MustCompile(`(?i)https?://[^\s"'<>()\[\]{}]+`)
	geminiTokensLine = regexp.MustCompile(`"tokens"\s*:\s*\{`)
	geminiModelLine  = regexp.MustCompile(`"type"\s*:\s*"gemini"`)
)

type geminiHook struct {
	SessionID      string          `json:"session_id"`
	TranscriptPath string          `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	Event          string          `json:"hook_event_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolResponse   json.RawMessage `json:"tool_response"`
	MCPContext     *struct {
		ServerName string `json:"server_name"`
		ToolName   string `json:"tool_name"`
	} `json:"mcp_context"`
	Prompt         json.RawMessage `json:"prompt"`
	PromptResponse json.RawMessage `json:"prompt_response"`
	Reason         json.RawMessage `json:"reason"`
}

func (h geminiHook) validate() error {
	if err := (claudeHook{Event: h.Event, CWD: h.CWD, ToolName: h.ToolName, TranscriptPath: h.TranscriptPath}).validate(); err != nil {
		return err
	}
	if m := h.MCPContext; m != nil {
		if !namePattern.MatchString(m.ServerName) {
			return invalidField("mcp_context.server_name", m.ServerName)
		}
		if !namePattern.MatchString(m.ToolName) {
			return invalidField("mcp_context.tool_name", m.ToolName)
		}
	}
	return nil
}

func (h geminiHook) outcome() string {
	if h.Event != "AfterTool" {
		return ""
	}
	var resp struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(h.ToolResponse, &resp) == nil && len(resp.Error) > 0 && string(resp.Error) != "null" {
		return receipt.OutcomeError
	}
	return receipt.OutcomeOK
}

type geminiAdapter struct{}

func (geminiAdapter) harness() string { return harnessGemini }

func (geminiAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h geminiHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Gemini CLI hook payload: not a JSON object of the expected shape")
	}
	if err := keys.ValidateSessionID(h.SessionID); err != nil {
		return event{}, malformed("%v", err)
	}
	if err := h.validate(); err != nil {
		return event{}, err
	}
	if err := installedOn(cfg, h.Event); err != nil {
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
		eventType:  geminiEventTypes[h.Event],
		transcript: h.TranscriptPath,
		paths:      geminiPaths(h.ToolName, toolInput),
		web:        geminiWeb(h.ToolName, toolInput),
		content: []contentField{
			{"prompt", h.Prompt},
			{"tool_input", h.ToolInput},
			{"tool_response", h.ToolResponse},
			{"reason", h.Reason},
			{"prompt_response", h.PromptResponse},
		},
		checks: []mandate.ActionInput{{Tool: h.ToolName, Input: toolInput}},
		policy: geminiPolicyChecks(h, toolInput),
		ends:   h.Event == "SessionEnd",
		pre:    h.Event == geminiBeforeTool,
		model: func(cfg Config, current receipt.Model) (receipt.Model, error) {
			if m := geminiModel(h.TranscriptPath, h.SessionID, cfg.Gemini.GeminiDir); m != "" {
				return receipt.Model{ID: m, Source: receipt.ModelSourceTranscript}, nil
			}
			if current.ID != "" {
				return current, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	if h.ToolName != "" {
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: geminiToolKind(h.ToolName, h.MCPContext != nil), Outcome: h.outcome()}
		if m := h.MCPContext; m != nil {
			ev.tool.MCP = &receipt.MCPTool{Server: m.ServerName, Tool: m.ToolName}
		}
	}
	return ev, nil
}

func (geminiAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	paths := cfg.Gemini
	paths.ProjectDir = projectDir
	return paths
}

func (geminiAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Gemini.Home, cfg.Gemini.GeminiDir
}

func (geminiAdapter) usage(cfg Config, ev event) (receipt.Counters, []string, string, error) {
	if ev.native != "AfterAgent" && ev.native != "SessionEnd" {
		return receipt.Counters{}, nil, "", nil
	}
	total, models, ok := geminiUsage(ev.transcript, ev.session, cfg.Gemini.GeminiDir)
	if !ok {
		return receipt.Counters{}, nil, "", nil
	}
	return total, models, UsageSourceGeminiLog, nil
}

func (geminiAdapter) lateUsage(Config) bool { return false }

func geminiPolicyCheck(h geminiHook, input map[string]any) mandate.ActionInput {
	if m := h.MCPContext; m != nil {
		return mandate.ActionInput{Tool: "mcp__" + m.ServerName + "__" + m.ToolName, Input: input}
	}
	if strings.HasPrefix(h.ToolName, "mcp_") {
		return mandate.ActionInput{Tool: policy.ToolUnmapped, Input: input}
	}
	return policyCheck(geminiTools, h.ToolName, input, h.CWD)
}

func geminiPolicyChecks(h geminiHook, input map[string]any) []mandate.ActionInput {
	switch h.ToolName {
	case "web_fetch":
		prompt, _ := input["prompt"].(string)
		// The prompt is free text, so no extraction proves which hosts it reaches: only a deny can decide it.
		checks := []mandate.ActionInput{{Input: input}}
		for _, u := range geminiURL.FindAllString(prompt, -1) {
			checks = append(checks, mandate.ActionInput{Tool: "WebFetch", Input: map[string]any{"url": u}})
		}
		return checks
	case "read_mcp_resource", "list_mcp_resources":
		if server, ok := input["serverName"].(string); ok && namePattern.MatchString(server) {
			return []mandate.ActionInput{{Tool: "mcp__" + server + "__" + h.ToolName, Input: input}}
		}
		return []mandate.ActionInput{{Tool: policy.ToolUnmapped, Input: input}}
	case "read_many_files":
		return []mandate.ActionInput{{Tool: h.ToolName, Input: input}, {Tool: "Read", Input: map[string]any{}}}
	}
	return []mandate.ActionInput{geminiPolicyCheck(h, input)}
}

func geminiToolKind(name string, mcp bool) string {
	switch name {
	case "run_shell_command":
		return "shell"
	case "write_file", "replace":
		return "edit"
	case "read_file", "read_many_files":
		return "read"
	case "glob", "grep_search", "list_directory":
		return "search"
	case "web_fetch", "google_web_search":
		return "web"
	case "invoke_agent":
		return "subagent"
	}
	if mcp {
		return "mcp"
	}
	return "other"
}

func geminiPaths(tool string, input map[string]any) []pathRef {
	switch tool {
	case "write_file", "replace", "read_file":
		if p, ok := input["file_path"].(string); ok {
			return []pathRef{{field: "tool_input.file_path", value: p}}
		}
	}
	return nil
}

func geminiWeb(tool string, input map[string]any) webAccess {
	switch tool {
	case "google_web_search":
		q, _ := input["query"].(string)
		return webAccess{web: &receipt.Web{Kind: "search"}, field: "web_query", value: q, hasData: q != ""}
	case "web_fetch":
		return webAccess{web: &receipt.Web{Kind: "fetch"}}
	}
	return webAccess{}
}

func geminiChat(path, geminiDir string) (*os.File, int64, bool) {
	if path == "" || geminiDir == "" || !strings.HasSuffix(path, ".jsonl") {
		return nil, 0, false
	}
	clean := filepath.Clean(path)
	if !within(filepath.Join(geminiDir, "tmp"), clean) {
		return nil, 0, false
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, 0, false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, false
	}
	return f, info.Size(), true
}

type geminiChatLine struct {
	SessionID string `json:"sessionId"`
	ID        string `json:"id"`
	Type      string `json:"type"`
	Model     string `json:"model"`
	Tokens    *struct {
		Input    int64 `json:"input"`
		Output   int64 `json:"output"`
		Cached   int64 `json:"cached"`
		Thoughts int64 `json:"thoughts"`
		Tool     int64 `json:"tool"`
	} `json:"tokens"`
}

func geminiModel(path, session, geminiDir string) string {
	f, size, ok := geminiChat(path, geminiDir)
	if !ok {
		return ""
	}
	defer f.Close()
	if !geminiChatOf(f, session) {
		return ""
	}
	offset := max(size-transcriptTail, 0)
	buf := make([]byte, size-offset)
	if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	lines := bytes.Split(buf, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if !geminiModelLine.Match(lines[i]) {
			continue
		}
		var l geminiChatLine
		if json.Unmarshal(lines[i], &l) != nil || l.Type != "gemini" {
			continue
		}
		if l.Model != "" && validModel(l.Model) == nil {
			return l.Model
		}
	}
	return ""
}

func geminiChatOf(f *os.File, session string) bool {
	first, err := bufio.NewReaderSize(io.NewSectionReader(f, 0, 64<<10), 64<<10).ReadSlice('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	var head geminiChatLine
	return json.Unmarshal(first, &head) == nil && head.SessionID == session
}

func geminiUsage(path, session, geminiDir string) (receipt.Counters, []string, bool) {
	f, size, ok := geminiChat(path, geminiDir)
	if !ok || size > geminiChatScanLimit {
		if ok {
			_ = f.Close()
		}
		return receipt.Counters{}, nil, false
	}
	defer f.Close()
	if !geminiChatOf(f, session) {
		return receipt.Counters{}, nil, false
	}
	turns := map[string]receipt.Counters{}
	var order []string
	var models []string
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		if geminiTokensLine.Match(line) {
			var l geminiChatLine
			if json.Unmarshal(line, &l) == nil && l.Type == "gemini" && l.ID != "" && l.Tokens != nil {
				t := l.Tokens
				if t.Input >= 0 && t.Output >= 0 && t.Cached >= 0 && t.Thoughts >= 0 && t.Tool >= 0 {
					if _, seen := turns[l.ID]; !seen {
						order = append(order, l.ID)
					}
					turns[l.ID] = receipt.Counters{TokensIn: max(t.Input-t.Cached, 0) + t.Tool, TokensCacheRead: min(t.Cached, t.Input), TokensOut: t.Output + t.Thoughts}
					if l.Model != "" && validModel(l.Model) == nil && !slices.Contains(models, l.Model) {
						models = append(models, l.Model)
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	var total receipt.Counters
	for _, id := range order {
		total = total.Add(turns[id])
	}
	return total, models, !total.IsZero()
}
