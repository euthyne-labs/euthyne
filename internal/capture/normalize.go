package capture

import (
	"encoding/json"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

type policyTool struct {
	check string
	kind  string
	keys  map[string]string
	cwd   string
}

func (t policyTool) input(native map[string]any) map[string]any {
	if len(t.keys) == 0 || native == nil {
		return native
	}
	mapped := make(map[string]any, len(native))
	for k, v := range native {
		if _, renamed := t.keys[k]; !renamed {
			mapped[k] = v
		}
	}
	for from, to := range t.keys {
		if v, ok := native[from]; ok {
			mapped[to] = v
		}
	}
	return mapped
}

func (t policyTool) action(name string, native map[string]any, cwd string) mandate.ActionInput {
	check := t.check
	if check == "" {
		check = name
	}
	in := mandate.ActionInput{Tool: check, Input: t.input(native)}
	if t.cwd == "" {
		return in
	}
	if dir, ok := native[t.cwd].(string); ok && dir != "" {
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(cwd, dir)
		}
		in.Cwd = filepath.Clean(dir)
	}
	return in
}

func policyCheck(tools map[string]policyTool, native string, input map[string]any, cwd string) mandate.ActionInput {
	if t, ok := tools[native]; ok {
		return t.action(native, input, cwd)
	}
	return mandate.ActionInput{Tool: policy.ToolUnmapped, Input: input}
}

func fileChecks(check string, input map[string]any, keys []string) []mandate.ActionInput {
	var checks []mandate.ActionInput
	for _, key := range keys {
		if p, ok := input[key].(string); ok {
			mapped := maps.Clone(input)
			for _, k := range keys {
				delete(mapped, k)
			}
			mapped["file_path"] = p
			checks = append(checks, mandate.ActionInput{Tool: check, Input: mapped})
		}
	}
	if len(checks) == 0 {
		return []mandate.ActionInput{{Tool: check, Input: input}}
	}
	return checks
}

func expandHome(p string) string {
	name, rest, _ := strings.Cut(strings.TrimPrefix(p, "~"), "/")
	if !strings.HasPrefix(p, "~") {
		return p
	}
	var home string
	if name == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		home = h
	} else {
		u, err := user.Lookup(name)
		if err != nil || u.HomeDir == "" {
			return p
		}
		home = u.HomeDir
	}
	return filepath.Join(home, rest)
}

func expandHomes(checks []mandate.ActionInput) []mandate.ActionInput {
	for i := range checks {
		for _, key := range []string{"file_path", "notebook_path", "path"} {
			if p, ok := checks[i].Input[key].(string); ok && strings.HasPrefix(p, "~") {
				checks[i].Input = maps.Clone(checks[i].Input)
				checks[i].Input[key] = expandHome(p)
			}
		}
	}
	return checks
}

var preEvents = map[string]struct{ field, name string }{
	harnessClaudeCode: {"hook_event_name", eventPreToolUse},
	harnessCodex:      {"hook_event_name", eventPreToolUse},
	harnessCursor:     {"hook_event_name", cursorPreToolUse},
	harnessGemini:     {"hook_event_name", geminiBeforeTool},
	harnessGrok:       {"hookEventName", grokPreToolUse},
	harnessHermes:     {"hook_event_name", hermesPreToolCall},
	harnessCopilot:    {"", copilotPreToolUse},
}

func Enforces(harness string) bool {
	_, ok := preEvents[harness]
	return ok
}

func PreEventName(harness string) string {
	return preEvents[harness].name
}

func PreEvent(harness string, raw []byte) bool {
	p, ok := preEvents[harness]
	if !ok || p.field == "" {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	var name string
	return json.Unmarshal(fields[p.field], &name) == nil && name == p.name
}

func installedOn(cfg Config, native string) error {
	if cfg.Event != "" && cfg.Event != native {
		return malformed("the payload is not the %s event this hook was installed on", cfg.Event)
	}
	return nil
}
