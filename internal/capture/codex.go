package capture

import (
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
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessCodex       = "codex"
	codexToolPatch     = "apply_patch"
	UsageSourceRollout = "codex_rollout"
)

var (
	codexEventTypes = map[string]string{
		"SessionStart":      "session.start",
		"SessionEnd":        "session.end",
		"UserPromptSubmit":  "prompt.submit",
		eventPreToolUse:     "tool.pre",
		"PostToolUse":       "tool.post",
		"PermissionRequest": "permission.decision",
		"SubagentStart":     "subagent.start",
		"SubagentStop":      "subagent.stop",
		"Stop":              "turn.end",
		"Interrupt":         "turn.end",
	}
	rolloutTokenLine   = regexp.MustCompile(`"type"\s*:\s*"token_count"`)
	rolloutContextLine = regexp.MustCompile(`"type"\s*:\s*"turn_context"`)
	patchFileLine      = regexp.MustCompile(`^\*\*\* (?:Add File|Update File|Delete File|Move to):(.*)$`)
	patchMarkers       = []string{"*** Begin Patch", "*** End Patch", "*** End of File"}
)

type codexHook struct {
	SessionID            string          `json:"session_id"`
	TurnID               string          `json:"turn_id"`
	CWD                  string          `json:"cwd"`
	Event                string          `json:"hook_event_name"`
	TranscriptPath       *string         `json:"transcript_path"`
	Model                json.RawMessage `json:"model"`
	PermissionMode       string          `json:"permission_mode"`
	ToolName             string          `json:"tool_name"`
	ToolUseID            string          `json:"tool_use_id"`
	ToolInput            json.RawMessage `json:"tool_input"`
	ToolResponse         json.RawMessage `json:"tool_response"`
	Prompt               json.RawMessage `json:"prompt"`
	LastAssistantMessage json.RawMessage `json:"last_assistant_message"`
	Reason               json.RawMessage `json:"reason"`
	AgentID              string          `json:"agent_id"`
	AgentType            string          `json:"agent_type"`
}

func (h codexHook) transcript() string {
	if h.TranscriptPath == nil {
		return ""
	}
	return *h.TranscriptPath
}

func (h codexHook) validate() error {
	if err := (claudeHook{Event: h.Event, CWD: h.CWD, ToolName: h.ToolName, ToolUseID: h.ToolUseID, AgentID: h.AgentID, AgentType: h.AgentType, PermissionMode: h.PermissionMode, TranscriptPath: h.transcript()}).validate(); err != nil {
		return err
	}
	if h.TurnID != "" && !idPattern.MatchString(h.TurnID) {
		return invalidField("turn_id", h.TurnID)
	}
	return nil
}

type codexAdapter struct{}

func (codexAdapter) harness() string { return harnessCodex }

func (codexAdapter) decode(_ Config, raw []byte) (event, error) {
	var h codexHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Codex hook payload: not a JSON object of the expected shape")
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
	hookModel, err := modelID(h.Model)
	if err != nil {
		return event{}, err
	}
	if hookModel != "" {
		if err := validModel(hookModel); err != nil {
			return event{}, err
		}
	}
	paths := codexPaths(h.ToolName, toolInput, h.CWD)
	ev := event{
		session:    h.SessionID,
		cwd:        h.CWD,
		native:     h.Event,
		eventType:  codexEventTypes[h.Event],
		mode:       h.PermissionMode,
		transcript: h.transcript(),
		paths:      paths,
		content: []contentField{
			{"prompt", h.Prompt},
			{"tool_input", h.ToolInput},
			{"tool_response", h.ToolResponse},
			{"reason", h.Reason},
			{"last_assistant_message", h.LastAssistantMessage},
		},
		checks:  codexChecks(h, toolInput, paths),
		partial: h.ToolName == codexToolPatch && slices.ContainsFunc(paths, func(p pathRef) bool { return p.value == "" }),
		ends:    h.Event == "SessionEnd",
		pre:     h.Event == eventPreToolUse,
		model: func(cfg Config, current receipt.Model) (receipt.Model, error) {
			if hookModel != "" {
				return receipt.Model{ID: hookModel, Source: receipt.ModelSourceHook}, nil
			}
			if current.ID != "" && current.Source != receipt.ModelSourceUnknown {
				return current, nil
			}
			if m := rolloutModel(h.transcript(), cfg.Codex.CodexHome); m != "" {
				return receipt.Model{ID: m, Source: receipt.ModelSourceTranscript}, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	if h.AgentID != "" {
		ev.agent = &receipt.Agent{ID: h.AgentID, Type: h.AgentType}
	}
	if h.ToolName != "" {
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: codexToolKind(h.ToolName), UseID: h.ToolUseID, MCP: mcpTool(h.ToolName)}
	}
	return ev, nil
}

func (codexAdapter) settings(cfg Config, ev event, projectDir string) mandate.Source {
	paths := cfg.Codex
	paths.ProjectDir = projectDir
	paths.Transcript = ev.transcript
	return paths
}

func (codexAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Codex.Home, cfg.Codex.CodexHome
}

func (codexAdapter) usage(cfg Config, ev event) (receipt.Counters, []string, string, error) {
	if ev.agent != nil {
		return receipt.Counters{}, nil, "", nil
	}
	total, model, ok := rolloutUsage(ev.transcript, cfg.Codex.CodexHome)
	if !ok {
		return receipt.Counters{}, nil, "", nil
	}
	var models []string
	if model != "" {
		models = []string{model}
	}
	return total, models, UsageSourceRollout, nil
}

func (codexAdapter) lateUsage(Config) bool { return false }

func codexToolKind(name string) string {
	if name == codexToolPatch {
		return "edit"
	}
	return toolKind(name)
}

func codexPaths(tool string, input map[string]any, cwd string) []pathRef {
	if tool != codexToolPatch {
		return nil
	}
	patch, _ := input["command"].(string)
	if patch == "" {
		patch, _ = input["input"].(string)
	}
	return patchPaths(patch, cwd, "tool_input.command")
}

func patchPaths(patch, cwd, field string) []pathRef {
	var paths []pathRef
	seen := map[string]bool{}
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimRight(line, "\r")
		if !strings.HasPrefix(line, "*** ") || slices.Contains(patchMarkers, strings.TrimSpace(line)) {
			continue
		}
		p := ""
		if m := patchFileLine.FindStringSubmatch(line); m != nil {
			p = strings.TrimSpace(m[1])
		}
		if p != "" && !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		if p != "" {
			p = filepath.Clean(p)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		paths = append(paths, pathRef{field: field, value: p})
	}
	return paths
}

func codexChecks(h codexHook, input map[string]any, paths []pathRef) []mandate.ActionInput {
	if h.ToolName != codexToolPatch {
		return []mandate.ActionInput{{Tool: h.ToolName, Input: input, Mode: h.PermissionMode}}
	}
	checks := make([]mandate.ActionInput, 0, len(paths))
	for _, p := range paths {
		if p.value != "" {
			checks = append(checks, mandate.ActionInput{Tool: "Edit", Input: map[string]any{"file_path": p.value}, Mode: h.PermissionMode})
		}
	}
	return checks
}

func codexTranscript(path, codexHome string) (*os.File, int64, bool) {
	if path == "" || codexHome == "" || !strings.HasSuffix(path, ".jsonl") {
		return nil, 0, false
	}
	clean := filepath.Clean(path)
	if !within(filepath.Join(codexHome, "sessions"), clean) && !within(filepath.Join(codexHome, "archived_sessions"), clean) {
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

func rolloutTail(path, codexHome string) [][]byte {
	f, size, ok := codexTranscript(path, codexHome)
	if !ok {
		return nil
	}
	defer f.Close()
	offset := max(size-transcriptTail, 0)
	buf := make([]byte, size-offset)
	if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
		return nil
	}
	return bytes.Split(buf, []byte("\n"))
}

type rolloutLine struct {
	Type    string `json:"type"`
	Payload struct {
		Type  string `json:"type"`
		Model string `json:"model"`
		Info  *struct {
			Total struct {
				Input      int64 `json:"input_tokens"`
				Cached     int64 `json:"cached_input_tokens"`
				CacheWrite int64 `json:"cache_write_input_tokens"`
				Output     int64 `json:"output_tokens"`
			} `json:"total_token_usage"`
		} `json:"info"`
	} `json:"payload"`
}

func rolloutModel(path, codexHome string) string {
	lines := rolloutTail(path, codexHome)
	for i := len(lines) - 1; i >= 0; i-- {
		if !rolloutContextLine.Match(lines[i]) {
			continue
		}
		var l rolloutLine
		if json.Unmarshal(lines[i], &l) != nil || l.Type != "turn_context" {
			continue
		}
		if m := l.Payload.Model; m != "" && validModel(m) == nil {
			return m
		}
	}
	return ""
}

func rolloutUsage(path, codexHome string) (receipt.Counters, string, bool) {
	lines := rolloutTail(path, codexHome)
	var total receipt.Counters
	found := false
	model := ""
	for i := len(lines) - 1; i >= 0; i-- {
		switch {
		case !found && rolloutTokenLine.Match(lines[i]):
			var l rolloutLine
			if json.Unmarshal(lines[i], &l) != nil || l.Type != "event_msg" || l.Payload.Type != "token_count" || l.Payload.Info == nil {
				continue
			}
			t := l.Payload.Info.Total
			if t.Input < 0 || t.Cached < 0 || t.CacheWrite < 0 || t.Output < 0 {
				continue
			}
			total = receipt.Counters{TokensIn: max(t.Input-t.Cached-t.CacheWrite, 0), TokensCacheRead: t.Cached, TokensCacheWrite: t.CacheWrite, TokensOut: t.Output}
			found = true
		case found && model == "" && rolloutContextLine.Match(lines[i]):
			var l rolloutLine
			if json.Unmarshal(lines[i], &l) == nil && l.Type == "turn_context" && validModel(l.Payload.Model) == nil {
				model = l.Payload.Model
			}
		}
		if found && model != "" {
			break
		}
	}
	return total, model, found && !total.IsZero()
}
