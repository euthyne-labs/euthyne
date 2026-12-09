package capture

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"regexp"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessDevin        = "devin-desktop"
	HarnessDevin        = harnessDevin
	DevinSettingsPrefix = "urn:euthyne:settings:devin-desktop:"
	devinUnknownModel   = "Unknown"
)

var (
	devinEventPattern = regexp.MustCompile(`^[a-z_]{1,64}$`)
	devinEventTypes   = map[string]string{
		"pre_user_prompt":       "prompt.submit",
		"post_read_code":        "tool.post",
		"post_write_code":       "tool.post",
		"post_run_command":      "tool.post",
		"post_mcp_tool_use":     "tool.post",
		"post_cascade_response": "turn.end",
	}
	devinContent = []string{"user_prompt", "command_line", "edits", "mcp_tool_arguments", "mcp_result", "response"}
)

type devinHook struct {
	Event        string          `json:"agent_action_name"`
	TrajectoryID string          `json:"trajectory_id"`
	Model        *string         `json:"model_name"`
	ToolInfo     json.RawMessage `json:"tool_info"`
}

type devinInfo map[string]json.RawMessage

func (t devinInfo) str(key string) (string, error) {
	raw := bytes.TrimSpace(t[key])
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", malformed("decode tool_info.%s: not a JSON string", key)
	}
	return s, nil
}

func decodeDevinInfo(raw json.RawMessage) (devinInfo, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return devinInfo{}, nil
	}
	var info devinInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return nil, malformed("decode tool_info: not a JSON object")
	}
	return info, nil
}

type devinAdapter struct{}

func (devinAdapter) harness() string { return harnessDevin }

func (devinAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h devinHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Devin Desktop hook payload: not a JSON object of the expected shape")
	}
	if err := keys.ValidateSessionID(h.TrajectoryID); err != nil {
		return event{}, malformed("%v", err)
	}
	if !devinEventPattern.MatchString(h.Event) {
		return event{}, invalidField("agent_action_name", h.Event)
	}
	// Cascade passes no cwd: hooks run in the workspace root, or the repo being worked on in a multi-repo workspace.
	cwd := cfg.HookDir
	if !filepath.IsAbs(cwd) || !plainText(cwd, maxCWDBytes) {
		return event{}, invalidField("hook working directory", cwd)
	}
	info, err := decodeDevinInfo(h.ToolInfo)
	if err != nil {
		return event{}, err
	}
	hookModel, hasModel := "", h.Model != nil
	if hasModel && *h.Model != devinUnknownModel && validModel(*h.Model) == nil {
		hookModel = *h.Model
	}
	ev := event{
		session:   h.TrajectoryID,
		cwd:       cwd,
		native:    h.Event,
		eventType: devinEventTypes[h.Event],
		checks:    []mandate.ActionInput{{}},
		model: func(_ Config, current receipt.Model) (receipt.Model, error) {
			switch {
			case hookModel != "":
				return receipt.Model{ID: hookModel, Source: receipt.ModelSourceHook}, nil
			case !hasModel && current.ID != "":
				return current, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	for _, name := range devinContent {
		ev.content = append(ev.content, contentField{name, info[name]})
	}
	if err := devinTool(&ev, h.Event, info); err != nil {
		return event{}, err
	}
	return ev, nil
}

func devinTool(ev *event, name string, info devinInfo) error {
	switch name {
	case "post_read_code", "post_write_code":
		p, err := info.str("file_path")
		if err != nil {
			return err
		}
		tool, kind, check := "read_code", "read", "Read"
		if name == "post_write_code" {
			tool, kind, check = "write_code", "edit", "Edit"
		}
		ev.tool = &receipt.Tool{Name: tool, Kind: kind}
		ev.paths = []pathRef{{field: "tool_info.file_path", value: p}}
		ev.checks = []mandate.ActionInput{{Tool: check, Input: map[string]any{"file_path": p}}}
	case "post_run_command":
		command, err := info.str("command_line")
		if err != nil {
			return err
		}
		ev.tool = &receipt.Tool{Name: "run_command", Kind: "shell"}
		ev.checks = []mandate.ActionInput{{Tool: "Bash", Input: map[string]any{"command": command}}}
	case "post_mcp_tool_use":
		server, err := info.str("mcp_server_name")
		if err != nil {
			return err
		}
		tool, err := info.str("mcp_tool_name")
		if err != nil {
			return err
		}
		if !namePattern.MatchString(server) {
			return invalidField("tool_info.mcp_server_name", server)
		}
		if !namePattern.MatchString(tool) {
			return invalidField("tool_info.mcp_tool_name", tool)
		}
		args, err := decodeToolInput(info["mcp_tool_arguments"])
		if err != nil {
			return err
		}
		full := "mcp__" + server + "__" + tool
		if !namePattern.MatchString(full) {
			return invalidField("tool_info.mcp_tool_name", full)
		}
		ev.tool = &receipt.Tool{Name: full, Kind: "mcp", MCP: &receipt.MCPTool{Server: server, Tool: tool}}
		ev.checks = []mandate.ActionInput{{Tool: full, Input: args}}
	}
	return nil
}

func (devinAdapter) settings(_ Config, _ event, projectDir string) mandate.Source {
	return devinSource{project: projectDir}
}

func (devinAdapter) checkDirs(Config) (string, string) { return "", "" }

func (devinAdapter) usage(Config, event) (receipt.Counters, []string, string, error) {
	return receipt.Counters{}, nil, "", nil
}

func (devinAdapter) lateUsage(Config) bool { return false }

type devinSource struct{ project string }

func (devinSource) Watched() []string { return nil }

// Euthyne reads none of Cascade's own permission settings, so the mandate must stay non-verbatim and checks undecidable.
func (devinSource) Capture() (mandate.Captured, error) {
	return mandate.Captured{Incomplete: true}, nil
}

func (devinSource) Prefix() string { return DevinSettingsPrefix }

func (s devinSource) Project() string { return s.project }
