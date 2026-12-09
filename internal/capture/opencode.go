package capture

import (
	"bytes"
	"encoding/json"
	"math"
	"path/filepath"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessOpenCode       = "opencode"
	UsageSourceOpenCode   = "opencode_session"
	openCodeRejected      = "reject"
	openCodeToolPatch     = "apply_patch"
	openCodeSessionDelete = "SessionDeleted"
)

var openCodeEventTypes = map[string]string{
	"SessionCreated":      "session.start",
	"ChatMessage":         "prompt.submit",
	"ToolExecuteAfter":    "tool.post",
	"PermissionAsked":     "permission.decision",
	"PermissionReplied":   "permission.decision",
	"SessionIdle":         "turn.end",
	"SessionError":        "turn.end",
	openCodeSessionDelete: "session.end",
}

type openCodeHook struct {
	SessionID string          `json:"session_id"`
	CWD       string          `json:"cwd"`
	Event     string          `json:"hook_event_name"`
	Input     json.RawMessage `json:"input"`
	Output    json.RawMessage `json:"output"`
	Props     json.RawMessage `json:"event"`
	Asked     json.RawMessage `json:"asked"`
	Usage     *openCodeUsage  `json:"usage"`
}

type openCodeUsage struct {
	Session  *openCodeTotals  `json:"session"`
	Messages []openCodeTotals `json:"messages"`
}

type openCodeTotals struct {
	Tokens *struct {
		Input     int64 `json:"input"`
		Output    int64 `json:"output"`
		Reasoning int64 `json:"reasoning"`
		Cache     struct {
			Read  int64 `json:"read"`
			Write int64 `json:"write"`
		} `json:"cache"`
	} `json:"tokens"`
	Cost  float64 `json:"cost"`
	Model string  `json:"model"`
}

func (t openCodeTotals) counters() (receipt.Counters, bool) {
	k := t.Tokens
	if k == nil {
		return receipt.Counters{}, false
	}
	if k.Input < 0 || k.Output < 0 || k.Reasoning < 0 || k.Cache.Read < 0 || k.Cache.Write < 0 || t.Cost < 0 || math.IsNaN(t.Cost) || t.Cost > 1e9 {
		return receipt.Counters{}, false
	}
	return receipt.Counters{
		TokensIn:         k.Input,
		TokensOut:        k.Output + k.Reasoning,
		TokensCacheRead:  k.Cache.Read,
		TokensCacheWrite: k.Cache.Write,
		CostMicros:       int64(math.Round(t.Cost * 1e6)),
	}, true
}

func tokenSum(c receipt.Counters) int64 {
	return c.TokensIn + c.TokensOut + c.TokensCacheRead + c.TokensCacheWrite
}

type openCodeToolCall struct {
	Tool   string          `json:"tool"`
	CallID string          `json:"callID"`
	Args   json.RawMessage `json:"args"`
	Model  *struct {
		ModelID string `json:"modelID"`
	} `json:"model"`
}

type openCodeChat struct {
	Message struct {
		Model *struct {
			ModelID string `json:"modelID"`
		} `json:"model"`
	} `json:"message"`
	Parts []struct {
		Type      string `json:"type"`
		Text      string `json:"text"`
		Synthetic bool   `json:"synthetic"`
	} `json:"parts"`
}

type openCodeEvent struct {
	Permission string `json:"permission"`
	Reply      string `json:"reply"`
	Tool       *struct {
		CallID string `json:"callID"`
	} `json:"tool"`
	Error json.RawMessage `json:"error"`
	Info  *struct {
		ParentID string `json:"parentID"`
	} `json:"info"`
}

type openCodeAdapter struct{}

func (openCodeAdapter) harness() string { return harnessOpenCode }

func decodeOptional(raw json.RawMessage, v any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}

func (openCodeAdapter) decode(_ Config, raw []byte) (event, error) {
	var h openCodeHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode OpenCode plugin payload: not a JSON object of the expected shape")
	}
	if err := keys.ValidateSessionID(h.SessionID); err != nil {
		return event{}, malformed("%v", err)
	}
	var call openCodeToolCall
	var chat openCodeChat
	var props, asked openCodeEvent
	for _, d := range []struct {
		raw json.RawMessage
		v   any
	}{{h.Input, &call}, {h.Props, &props}, {h.Asked, &asked}} {
		if err := decodeOptional(d.raw, d.v); err != nil {
			return event{}, malformed("decode OpenCode plugin payload: not a JSON object of the expected shape")
		}
	}
	if h.Event == "ChatMessage" {
		if err := decodeOptional(h.Output, &chat); err != nil {
			return event{}, malformed("decode OpenCode plugin payload: not a JSON object of the expected shape")
		}
	}
	tool, useID := call.Tool, call.CallID
	if h.Event == "PermissionAsked" || h.Event == "PermissionReplied" {
		perm := props
		if h.Event == "PermissionReplied" {
			perm = asked
		}
		tool = perm.Permission
		if perm.Tool != nil {
			useID = perm.Tool.CallID
		}
	}
	if h.Event != "ToolExecuteAfter" && !strings.HasPrefix(h.Event, "Permission") {
		tool, useID = "", ""
	}
	if err := (claudeHook{Event: h.Event, CWD: h.CWD, ToolName: tool, ToolUseID: useID}).validate(); err != nil {
		return event{}, err
	}
	toolInput, err := decodeToolInput(call.Args)
	if err != nil {
		return event{}, err
	}
	hookModel := ""
	switch {
	case call.Model != nil:
		hookModel = call.Model.ModelID
	case chat.Message.Model != nil:
		hookModel = chat.Message.Model.ModelID
	}
	if hookModel != "" {
		if err := validModel(hookModel); err != nil {
			return event{}, err
		}
	}
	denied := h.Event == "PermissionReplied" && props.Reply == openCodeRejected
	paths := openCodePaths(tool, toolInput, h.CWD)
	ev := event{
		session:   h.SessionID,
		cwd:       h.CWD,
		native:    h.Event,
		eventType: openCodeEventTypes[h.Event],
		paths:     paths,
		web:       openCodeWeb(tool, toolInput),
		content:   openCodeContent(h, call, chat, props),
		checks:    openCodeChecks(tool, toolInput, paths, denied),
		partial:   isPatch(tool) && slices.ContainsFunc(paths, func(p pathRef) bool { return p.value == "" }),
		ends:      h.Event == openCodeSessionDelete,
		reported:  openCodeReported(h.Usage),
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
	if tool != "" {
		ev.tool = &receipt.Tool{Name: tool, Kind: openCodeToolKind(tool), UseID: useID}
		switch {
		case h.Event == "ToolExecuteAfter":
			ev.tool.Outcome = receipt.OutcomeOK
		case denied:
			ev.tool.Outcome = receipt.OutcomeDenied
		}
	}
	return ev, nil
}

func openCodeContent(h openCodeHook, call openCodeToolCall, chat openCodeChat, props openCodeEvent) []contentField {
	var prompt json.RawMessage
	var texts []string
	for _, p := range chat.Parts {
		if p.Type == "text" && !p.Synthetic {
			texts = append(texts, p.Text)
		}
	}
	if len(texts) > 0 {
		prompt, _ = json.Marshal(strings.Join(texts, "\n"))
	}
	fields := []contentField{{"prompt", prompt}, {"tool_input", call.Args}, {"error", props.Error}}
	if h.Event == "ToolExecuteAfter" {
		fields = append(fields, contentField{"tool_response", h.Output})
	}
	return fields
}

func (openCodeAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	paths := cfg.OpenCode
	paths.ProjectDir = projectDir
	return paths
}

func (openCodeAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.OpenCode.Home, cfg.OpenCode.ConfigDir
}

func (openCodeAdapter) usage(_ Config, ev event) (receipt.Counters, []string, string, error) {
	if ev.reported == nil {
		return receipt.Counters{}, nil, "", nil
	}
	return ev.reported.total, ev.reported.models, UsageSourceOpenCode, nil
}

func openCodeReported(u *openCodeUsage) *reportedUsage {
	if u == nil {
		return nil
	}
	var summed receipt.Counters
	model := ""
	for _, m := range u.Messages {
		c, ok := m.counters()
		if !ok {
			return nil
		}
		summed = summed.Add(c)
		if m.Model != "" {
			model = m.Model
		}
	}
	total := summed
	if u.Session != nil {
		c, ok := u.Session.counters()
		if ok && tokenSum(c) > tokenSum(summed) {
			total = c
			if u.Session.Model != "" {
				model = u.Session.Model
			}
		}
	}
	if total.IsZero() {
		return nil
	}
	r := &reportedUsage{total: total}
	if model != "" && validModel(model) == nil {
		r.models = []string{model}
	}
	return r
}

func (openCodeAdapter) lateUsage(Config) bool { return false }

func openCodeToolKind(name string) string {
	switch name {
	case "bash":
		return "shell"
	case "edit", "write", "multiedit", "patch", openCodeToolPatch:
		return "edit"
	case "read":
		return "read"
	case "grep", "glob", "list", "codesearch":
		return "search"
	case "webfetch", "websearch":
		return "web"
	case "task":
		return "subagent"
	}
	return "other"
}

func openCodeWeb(tool string, input map[string]any) webAccess {
	switch tool {
	case "webfetch":
		return webOf("WebFetch", input)
	case "websearch":
		return webOf("WebSearch", input)
	}
	return webAccess{}
}

func openCodePaths(tool string, input map[string]any, cwd string) []pathRef {
	switch tool {
	case "edit", "write", "multiedit":
		p, _ := input["filePath"].(string)
		if p == "" {
			return nil
		}
		if !filepath.IsAbs(p) && cwd != "" {
			p = filepath.Join(cwd, p)
		}
		return []pathRef{{field: "tool_input.filePath", value: filepath.Clean(p)}}
	case "patch", openCodeToolPatch:
		text, _ := input["patchText"].(string)
		return patchPaths(text, cwd, "tool_input.patchText")
	}
	return nil
}

func openCodeChecks(tool string, input map[string]any, paths []pathRef, denied bool) []mandate.ActionInput {
	if isPatch(tool) {
		checks := make([]mandate.ActionInput, 0, len(paths))
		for _, p := range paths {
			if p.value != "" {
				checks = append(checks, mandate.ActionInput{Tool: "edit", Input: map[string]any{"file_path": p.value}, Denied: denied})
			}
		}
		return checks
	}
	return []mandate.ActionInput{{Tool: tool, Input: input, Denied: denied}}
}

func isPatch(tool string) bool {
	return tool == "patch" || tool == openCodeToolPatch
}
