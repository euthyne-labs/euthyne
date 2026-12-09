package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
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
	harnessHermes        = "hermes"
	HarnessHermes        = harnessHermes
	HermesSettingsPrefix = "urn:euthyne:settings:hermes:"
	hermesConfigName     = "config.yaml"
	hermesStatusBlocked  = "blocked"
	hermesStatusError    = "error"
	hermesPatchMode      = "patch"
	hermesPreToolCall    = "pre_tool_call"
	hermesMaxToolName    = 64
)

var (
	hermesEventTypes = map[string]string{
		"on_session_start":    "session.start",
		"pre_llm_call":        "prompt.submit",
		hermesPreToolCall:     "tool.pre",
		"post_tool_call":      "tool.post",
		"subagent_start":      "subagent.start",
		"subagent_stop":       "subagent.stop",
		"on_session_end":      "turn.end",
		"on_session_finalize": "session.end",
	}
	hermesPathTools = []string{"write_file", "patch", "read_file"}
	statusPattern   = regexp.MustCompile(`^[a-z_]{1,32}$`)
	hermesMCPName   = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

type HermesPaths struct {
	Home       string
	HermesHome string
}

func DefaultHermesPaths() (HermesPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return HermesPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	p := HermesPaths{Home: home, HermesHome: filepath.Join(home, ".hermes")}
	if dir := os.Getenv("HERMES_HOME"); dir != "" && filepath.IsAbs(dir) {
		p.HermesHome = filepath.Clean(dir)
	}
	return p, nil
}

func (p HermesPaths) Config() string { return filepath.Join(p.HermesHome, hermesConfigName) }

type hermesSource struct {
	config  string
	project string
}

func (s hermesSource) Watched() []string { return []string{s.config} }

func (s hermesSource) Prefix() string { return HermesSettingsPrefix }

func (s hermesSource) Project() string { return s.project }

func (s hermesSource) Capture() (mandate.Captured, error) {
	c := mandate.Captured{Incomplete: true}
	raw, err := os.ReadFile(s.config)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return c, nil
	case err != nil:
		return c, fmt.Errorf("read %s: %w", s.config, err)
	}
	c.Sources = []mandate.SourceRead{{ID: "user", Raw: raw}}
	return c, nil
}

type hermesHook struct {
	Event     string          `json:"hook_event_name"`
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
	SessionID string          `json:"session_id"`
	CWD       string          `json:"cwd"`
	Extra     hermesExtra     `json:"extra"`
}

type hermesExtra struct {
	TurnID         string          `json:"turn_id"`
	ToolCallID     string          `json:"tool_call_id"`
	Model          json.RawMessage `json:"model"`
	UserMessage    json.RawMessage `json:"user_message"`
	Result         json.RawMessage `json:"result"`
	DurationMS     *float64        `json:"duration_ms"`
	Status         string          `json:"status"`
	ErrorMessage   json.RawMessage `json:"error_message"`
	ChildSessionID string          `json:"child_session_id"`
	ChildRole      string          `json:"child_role"`
	ChildGoal      json.RawMessage `json:"child_goal"`
	ChildSummary   json.RawMessage `json:"child_summary"`
	Reason         json.RawMessage `json:"reason"`
}

func (h hermesHook) validate() error {
	if _, ok := hermesEventTypes[h.Event]; !ok {
		return invalidField("hook_event_name", h.Event)
	}
	if !filepath.IsAbs(h.CWD) || !plainText(h.CWD, maxCWDBytes) {
		return invalidField("cwd", h.CWD)
	}
	checks := []struct {
		field   string
		value   string
		pattern *regexp.Regexp
	}{
		{"tool_name", h.ToolName, namePattern},
		{"extra.tool_call_id", h.Extra.ToolCallID, idPattern},
		{"extra.turn_id", h.Extra.TurnID, idPattern},
		{"extra.child_session_id", h.Extra.ChildSessionID, idPattern},
		{"extra.child_role", h.Extra.ChildRole, namePattern},
		{"extra.status", h.Extra.Status, statusPattern},
	}
	for _, c := range checks {
		if c.value != "" && !c.pattern.MatchString(c.value) {
			return invalidField(c.field, c.value)
		}
	}
	if d := h.Extra.DurationMS; d != nil && (math.IsNaN(*d) || *d < 0 || *d > maxDurationMS) {
		return malformed("hook payload field extra.duration_ms is out of range")
	}
	return nil
}

func (h hermesHook) duration() *int64 {
	if h.Extra.DurationMS == nil {
		return nil
	}
	d := int64(*h.Extra.DurationMS)
	return &d
}

func (h hermesHook) outcome() string {
	if h.Event != "post_tool_call" {
		return ""
	}
	switch h.Extra.Status {
	case hermesStatusError:
		return receipt.OutcomeError
	case hermesStatusBlocked:
		return receipt.OutcomeDenied
	}
	return receipt.OutcomeOK
}

func (h hermesHook) eventType() string {
	if h.Event == "post_tool_call" && (h.Extra.Status == hermesStatusError || h.Extra.Status == hermesStatusBlocked) {
		return "tool.fail"
	}
	return hermesEventTypes[h.Event]
}

type hermesAdapter struct{}

func (hermesAdapter) harness() string { return harnessHermes }

func (hermesAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h hermesHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Hermes hook payload: not a JSON object of the expected shape")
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
	hookModel, err := modelID(h.Extra.Model)
	if err != nil {
		return event{}, err
	}
	if hookModel != "" {
		if err := validModel(hookModel); err != nil {
			return event{}, err
		}
	}
	paths := hermesPaths(h.ToolName, toolInput, h.CWD)
	ev := event{
		session:   h.SessionID,
		cwd:       h.CWD,
		native:    h.Event,
		eventType: h.eventType(),
		paths:     paths,
		content: []contentField{
			{"user_message", h.Extra.UserMessage},
			{"tool_input", h.ToolInput},
			{"tool_response", h.Extra.Result},
			{"error_message", h.Extra.ErrorMessage},
			{"child_goal", h.Extra.ChildGoal},
			{"child_summary", h.Extra.ChildSummary},
			{"reason", h.Extra.Reason},
		},
		partial: slices.ContainsFunc(paths, func(p pathRef) bool { return p.value == "" }),
		ends:    h.Event == "on_session_finalize",
		pre:     h.Event == hermesPreToolCall,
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
	if h.ToolName != "" {
		ev.checks = []mandate.ActionInput{{Tool: h.ToolName, Input: toolInput, Denied: h.Extra.Status == hermesStatusBlocked}}
		var servers []string
		if strings.HasPrefix(h.ToolName, "mcp_") {
			servers = hermesMCPServers(cfg.Hermes.Config())
		}
		ev.policy = expandHomes(hermesPolicyChecks(h.ToolName, toolInput, paths, h.CWD, servers))
		ev.tool = &receipt.Tool{Name: h.ToolName, Kind: hermesToolKind(h.ToolName), UseID: h.Extra.ToolCallID, Outcome: h.outcome(), DurationMS: h.duration(), MCP: mcpTool(h.ToolName)}
	}
	if h.Extra.ChildSessionID != "" {
		ev.agent = &receipt.Agent{ID: h.Extra.ChildSessionID, Type: h.Extra.ChildRole}
	}
	return ev, nil
}

func (hermesAdapter) settings(cfg Config, _ event, projectDir string) mandate.Source {
	return hermesSource{config: cfg.Hermes.Config(), project: projectDir}
}

func (hermesAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Hermes.Home, cfg.Hermes.HermesHome
}

func (hermesAdapter) usage(Config, event) (receipt.Counters, []string, string, error) {
	return receipt.Counters{}, nil, "", nil
}

func (hermesAdapter) lateUsage(Config) bool { return false }

func hermesToolKind(name string) string {
	switch {
	case name == "terminal" || name == "execute_code":
		return "shell"
	case name == "write_file" || name == "patch":
		return "edit"
	case name == "read_file":
		return "read"
	case name == "search_files":
		return "search"
	case strings.HasPrefix(name, "web_") || strings.HasPrefix(name, "browser_"):
		return "web"
	case name == "delegate_task":
		return "subagent"
	}
	return toolKind(name)
}

var hermesTools = map[string]policyTool{
	"terminal":         {check: "Bash", cwd: "workdir"},
	"execute_code":     {check: "Bash", keys: map[string]string{"code": "script"}},
	"process":          {check: "Bash", keys: map[string]string{"command": "process_command"}},
	"process_manage":   {check: "Bash", keys: map[string]string{"command": "process_command"}},
	"search_files":     {check: "Grep"},
	"web_search":       {check: "WebSearch"},
	"browser_navigate": {check: "WebFetch"},
	"memory":           {},
	"clarify":          {},
	"delegate_task":    {},
	"session_search":   {},
	"skill_view":       {},
	"skills_list":      {},
	"todo":             {},
	"todo_list":        {},
}

var hermesMediaTools = map[string]string{"vision_analyze": "image_url", "video_analyze": "video_url"}

var hermesFileTools = map[string]string{"write_file": "Write", "read_file": "Read", "patch": "Edit"}

func hermesMCPChecks(tool string, input map[string]any, servers []string) []mandate.ActionInput {
	unmapped := mandate.ActionInput{Tool: policy.ToolUnmapped, Input: input}
	type split struct{ server, name string }
	var splits []split
	add := func(server, name string) {
		if server != "" && name != "" && !slices.Contains(splits, split{server, name}) {
			splits = append(splits, split{server, name})
		}
	}
	originals := map[string][]string{}
	for _, s := range servers {
		safe := hermesMCPName.ReplaceAllString(s, "_")
		if !slices.Contains(originals[safe], s) {
			originals[safe] = append(originals[safe], s)
		}
	}
	if m := mcpTool(tool); m != nil {
		add(m.Server, m.Tool)
	}
	for _, safe := range slices.Sorted(maps.Keys(originals)) {
		for _, sep := range []string{"__", "_"} {
			if t, ok := strings.CutPrefix(tool, "mcp"+sep+safe+sep); ok {
				add(safe, t)
			}
		}
	}
	if len(splits) == 0 {
		return []mandate.ActionInput{unmapped}
	}
	var checks []mandate.ActionInput
	ambiguous := false
	for _, sp := range splits {
		names := []string{sp.server}
		for _, o := range originals[sp.server] {
			if !slices.Contains(names, o) {
				names = append(names, o)
			}
		}
		ambiguous = ambiguous || len(originals[sp.server]) > 1
		for _, n := range names {
			checks = append(checks, mandate.ActionInput{Tool: "mcp__" + n + "__" + sp.name, Input: input})
		}
	}
	// Hermes clamps MCP tool names to 64 characters with a hash suffix, so a name that long may not be the real one.
	if ambiguous || len(tool) >= hermesMaxToolName {
		checks = append(checks, unmapped)
	}
	return checks
}

func hermesMCPServers(config string) []string {
	raw, err := os.ReadFile(config)
	if err != nil {
		return nil
	}
	var servers []string
	in, indent := false, -1
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		ind := len(line) - len(strings.TrimLeft(line, " "))
		if ind == 0 {
			in = strings.HasPrefix(t, "mcp_servers:")
			indent = -1
			continue
		}
		if !in {
			continue
		}
		if indent < 0 {
			indent = ind
		}
		if ind != indent {
			continue
		}
		if key, _, ok := strings.Cut(t, ":"); ok {
			if name := strings.Trim(key, `"'`); name != "" {
				servers = append(servers, name)
			}
		}
	}
	return servers
}

func hermesPolicyChecks(tool string, input map[string]any, paths []pathRef, cwd string, servers []string) []mandate.ActionInput {
	if strings.HasPrefix(tool, "mcp_") {
		return hermesMCPChecks(tool, input, servers)
	}
	if check, ok := hermesFileTools[tool]; ok {
		checks := make([]mandate.ActionInput, 0, len(paths))
		for _, p := range paths {
			mapped := maps.Clone(input)
			delete(mapped, "path")
			if mapped == nil {
				mapped = map[string]any{}
			}
			if p.value != "" {
				mapped["file_path"] = p.value
			}
			checks = append(checks, mandate.ActionInput{Tool: check, Input: mapped})
		}
		if len(checks) == 0 {
			checks = append(checks, mandate.ActionInput{Tool: check, Input: input})
		}
		return checks
	}
	if tool == "web_extract" {
		urls, _ := input["urls"].([]any)
		var checks []mandate.ActionInput
		for _, u := range urls {
			checks = append(checks, mandate.ActionInput{Tool: "WebFetch", Input: map[string]any{"url": u}})
		}
		if len(checks) == 0 {
			checks = append(checks, mandate.ActionInput{Tool: "WebFetch", Input: input})
		}
		return checks
	}
	if key, ok := hermesMediaTools[tool]; ok {
		src, _ := input[key].(string)
		if u := strings.ToLower(src); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			return []mandate.ActionInput{{Tool: "WebFetch", Input: map[string]any{"url": src}}}
		}
		if src != "" {
			return []mandate.ActionInput{{Tool: "Read", Input: map[string]any{"file_path": src}}}
		}
		return []mandate.ActionInput{{Tool: policy.ToolUnmapped, Input: input}}
	}
	return []mandate.ActionInput{policyCheck(hermesTools, tool, input, cwd)}
}

func hermesPaths(tool string, input map[string]any, cwd string) []pathRef {
	if !slices.Contains(hermesPathTools, tool) {
		return nil
	}
	if mode, _ := input["mode"].(string); tool == "patch" && mode == hermesPatchMode {
		patch, _ := input["patch"].(string)
		return patchPaths(patch, cwd, "tool_input.patch")
	}
	p, ok := input["path"].(string)
	if !ok || p == "" {
		return nil
	}
	return []pathRef{{field: "tool_input.path", value: expandHome(p)}}
}
