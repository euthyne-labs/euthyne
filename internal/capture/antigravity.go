package capture

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	harnessAntigravity        = "antigravity"
	HarnessAntigravity        = harnessAntigravity
	UsageSourceAntigravity    = "antigravity_transcript"
	antigravityTranscriptMax  = 64 << 20
	antigravityPlannerStep    = "PLANNER_RESPONSE"
	antigravityTranscriptName = "transcript_full.jsonl"
)

var (
	antigravityEventTypes = map[string]string{
		"SessionStart": "session.start",
		"PostToolUse":  "tool.post",
		"Stop":         "turn.end",
	}
	antigravityToolKinds = map[string]string{
		"run_command":                "shell",
		"write_to_file":              "edit",
		"replace_file_content":       "edit",
		"multi_replace_file_content": "edit",
		"view_file":                  "read",
		"list_dir":                   "read",
		"find_by_name":               "search",
		"grep_search":                "search",
		"search_web":                 "web",
		"read_url_content":           "web",
		"invoke_subagent":            "subagent",
	}
	antigravityPathArgs = map[string]string{
		"write_to_file":              "TargetFile",
		"replace_file_content":       "TargetFile",
		"multi_replace_file_content": "TargetFile",
		"view_file":                  "AbsolutePath",
	}
	antigravityPlannerLine = regexp.MustCompile(`"type"\s*:\s*"PLANNER_RESPONSE"`)
)

type antigravityHook struct {
	ConversationID        string           `json:"conversationId"`
	WorkspacePaths        []string         `json:"workspacePaths"`
	TranscriptPath        string           `json:"transcriptPath"`
	ArtifactDirectoryPath string           `json:"artifactDirectoryPath"`
	ModelName             string           `json:"modelName"`
	ToolCall              *antigravityTool `json:"toolCall"`
	Error                 json.RawMessage  `json:"error"`
	TerminationReason     string           `json:"terminationReason"`
}

type antigravityTool struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

func (h antigravityHook) cwd() string {
	if len(h.WorkspacePaths) == 0 {
		return ""
	}
	return h.WorkspacePaths[0]
}

func (h antigravityHook) toolName() string {
	if h.ToolCall == nil {
		return ""
	}
	return h.ToolCall.Name
}

func (h antigravityHook) validate(event string) error {
	if _, ok := antigravityEventTypes[event]; !ok {
		return invalidField("hook event", event)
	}
	if err := (claudeHook{Event: event, CWD: h.cwd(), ToolName: h.toolName(), TranscriptPath: h.TranscriptPath}).validate(); err != nil {
		return err
	}
	if h.ArtifactDirectoryPath != "" && (!filepath.IsAbs(h.ArtifactDirectoryPath) || !plainText(h.ArtifactDirectoryPath, maxPathBytes)) {
		return invalidField("artifactDirectoryPath", h.ArtifactDirectoryPath)
	}
	if h.TerminationReason != "" && !namePattern.MatchString(h.TerminationReason) {
		return invalidField("terminationReason", h.TerminationReason)
	}
	if h.ModelName != "" {
		return validModel(h.ModelName)
	}
	return nil
}

func (h antigravityHook) failed() bool {
	var msg string
	return json.Unmarshal(h.Error, &msg) == nil && msg != ""
}

type antigravityAdapter struct{}

func (antigravityAdapter) harness() string { return harnessAntigravity }

func (antigravityAdapter) decode(cfg Config, raw []byte) (event, error) {
	var h antigravityHook
	if err := json.Unmarshal(raw, &h); err != nil {
		return event{}, malformed("decode Antigravity hook payload: not a JSON object of the expected shape")
	}
	if err := keys.ValidateSessionID(h.ConversationID); err != nil {
		return event{}, malformed("%v", err)
	}
	if err := h.validate(cfg.Event); err != nil {
		return event{}, err
	}
	var args json.RawMessage
	if h.ToolCall != nil {
		args = h.ToolCall.Args
	}
	input, err := decodeToolInput(args)
	if err != nil {
		return event{}, err
	}
	var failure json.RawMessage
	if h.failed() {
		failure = h.Error
	}
	var reason json.RawMessage
	if h.TerminationReason != "" {
		reason, _ = json.Marshal(h.TerminationReason)
	}
	ev := event{
		session:    h.ConversationID,
		cwd:        h.cwd(),
		native:     cfg.Event,
		eventType:  antigravityEventTypes[cfg.Event],
		transcript: h.TranscriptPath,
		paths:      antigravityPaths(h.toolName(), input),
		content: []contentField{
			{"tool_input", args},
			{"error", failure},
			{"reason", reason},
		},
		checks: []mandate.ActionInput{antigravityCheck(h.toolName(), input)},
		model: func(_ Config, current receipt.Model) (receipt.Model, error) {
			if h.ModelName != "" {
				return receipt.Model{ID: h.ModelName, Source: receipt.ModelSourceHook}, nil
			}
			if current.ID != "" {
				return current, nil
			}
			return receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}, nil
		},
	}
	if name := h.toolName(); name != "" {
		outcome := receipt.OutcomeOK
		if h.failed() {
			outcome = receipt.OutcomeError
		}
		kind, ok := antigravityToolKinds[name]
		if !ok {
			kind = toolKind(name)
		}
		ev.tool = &receipt.Tool{Name: name, Kind: kind, Outcome: outcome, MCP: mcpTool(name)}
	}
	return ev, nil
}

func (antigravityAdapter) settings(cfg Config, ev event, projectDir string) mandate.Source {
	paths := cfg.Antigravity
	paths.ProjectDir = projectDir
	paths.AppDir = antigravityApp(cfg.Antigravity.GeminiDir, ev.transcript)
	return paths
}

func (antigravityAdapter) checkDirs(cfg Config) (string, string) {
	return cfg.Antigravity.Home, cfg.Antigravity.GeminiDir
}

func (antigravityAdapter) usage(cfg Config, ev event) (receipt.Counters, []string, string, error) {
	total, ok := antigravityUsage(ev.transcript, cfg.Antigravity.GeminiDir)
	if !ok {
		return receipt.Counters{}, nil, "", nil
	}
	return total, nil, UsageSourceAntigravity, nil
}

func (antigravityAdapter) lateUsage(Config) bool { return false }

func antigravityPaths(tool string, input map[string]any) []pathRef {
	arg, ok := antigravityPathArgs[tool]
	if !ok {
		return nil
	}
	p, _ := input[arg].(string)
	if p == "" {
		return nil
	}
	return []pathRef{{field: "tool_input." + arg, value: p}}
}

func antigravityCheck(tool string, input map[string]any) mandate.ActionInput {
	switch antigravityToolKinds[tool] {
	case "shell":
		command, _ := input["CommandLine"].(string)
		return mandate.ActionInput{Tool: "Bash", Input: map[string]any{"command": command}}
	case "edit":
		target, _ := input["TargetFile"].(string)
		return mandate.ActionInput{Tool: "Edit", Input: map[string]any{"file_path": target}}
	}
	return mandate.ActionInput{Tool: tool, Input: input}
}

func antigravityApp(geminiDir, transcript string) string {
	if geminiDir == "" || transcript == "" {
		return ""
	}
	t := filepath.Clean(transcript)
	for _, app := range antigravityAppDirs {
		if within(filepath.Join(geminiDir, app, "brain"), t) {
			return app
		}
	}
	return ""
}

func antigravityUsage(path, geminiDir string) (receipt.Counters, bool) {
	if antigravityApp(geminiDir, path) == "" || filepath.Base(path) != antigravityTranscriptName {
		return receipt.Counters{}, false
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return receipt.Counters{}, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > antigravityTranscriptMax {
		return receipt.Counters{}, false
	}
	var total receipt.Counters
	r := bufio.NewReader(io.LimitReader(f, antigravityTranscriptMax))
	for {
		line, err := r.ReadBytes('\n')
		if antigravityPlannerLine.Match(line) {
			var step struct {
				Type      string `json:"type"`
				Input     int64  `json:"input_tokens"`
				CacheRead int64  `json:"cache_read_tokens"`
				Output    int64  `json:"output_tokens"`
			}
			if json.Unmarshal(line, &step) == nil && step.Type == antigravityPlannerStep && step.Input >= 0 && step.CacheRead >= 0 && step.Output >= 0 {
				total.TokensIn += max(step.Input-step.CacheRead, 0)
				total.TokensCacheRead += step.CacheRead
				total.TokensOut += step.Output
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return receipt.Counters{}, false
		}
	}
	return total, !total.IsZero()
}
