package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

var protectVars = []string{"HOME", "EUTHYNE_HOME", "XDG_DATA_HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_PROJECT_DIR", "GEMINI_DIR", "GEMINI_CLI_HOME", "GEMINI_PROJECT_DIR", "CURSOR_PROJECT_DIR", "COPILOT_HOME", "GROK_HOME", "HERMES_HOME", "TMPDIR"}

func hookProtection(home string) policy.Protection {
	p := policy.Protection{Vars: map[string]string{}}
	userHome, _ := os.UserHomeDir()
	p.Home = userHome
	for _, name := range protectVars {
		if v := os.Getenv(name); v != "" {
			p.Vars[name] = v
		}
	}
	addState := func(dir string) {
		if dir == "" || !filepath.IsAbs(dir) {
			return
		}
		for _, d := range []string{filepath.Clean(dir), resolvedOr(dir)} {
			if !slices.Contains(p.State, d) {
				p.State = append(p.State, d)
			}
		}
	}
	abs, _ := filepath.Abs(home)
	addState(abs)
	addState(defaultHome())
	addState(os.Getenv("EUTHYNE_HOME"))
	if userHome != "" {
		addState(filepath.Join(userHome, ".euthyne"))
		addState(filepath.Join(userHome, ".local", "share", "euthyne"))
	}
	if exe, err := os.Executable(); err == nil {
		addState(exe)
	}
	addSettings := func(file string) {
		if file == "" || !filepath.IsAbs(file) {
			return
		}
		for _, f := range []string{filepath.Clean(file), resolvedOr(file)} {
			if !slices.Contains(p.Settings, f) {
				p.Settings = append(p.Settings, f)
			}
		}
	}
	for _, a := range agents {
		f, err := a.userFile()
		if err != nil {
			continue
		}
		addSettings(f)
		switch a.harness {
		case harnessClaudeCode:
			addSettings(filepath.Join(filepath.Dir(f), "settings.local.json"))
		case harnessCodex:
			addSettings(filepath.Join(filepath.Dir(f), "config.toml"))
			addSettings(filepath.Join(filepath.Dir(f), "requirements.toml"))
		}
	}
	for _, f := range managedClaudeSettings {
		addSettings(f)
	}
	return p
}

var managedClaudeSettings = []string{
	"/Library/Application Support/ClaudeCode/managed-settings.json",
	"/etc/claude-code/managed-settings.json",
	"/etc/codex/requirements.toml",
}

func resolvedOr(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return filepath.Clean(p)
}

func preToolHookMissing(a agentSpec, cfg config.Config, dir string) bool {
	var files []string
	if hooks := a.userHooks(cfg); hooks != nil {
		files = append(files, hooks.Settings)
	} else if f, err := a.userFile(); err == nil {
		files = append(files, f)
	}
	for d := dir; d != "" && filepath.IsAbs(d) && !a.userOnly(); d = filepath.Dir(d) {
		files = append(files, a.repoSettings(d))
		if a.harness == harnessClaudeCode {
			files = append(files, filepath.Join(d, ".claude", "settings.json"))
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	guarded := false
	for _, f := range files {
		if a.yaml {
			guarded = guarded || a.yamlGuards(f)
			continue
		}
		o, err := readObject(f)
		if err != nil {
			continue
		}
		if v, ok := o.get("disableAllHooks"); ok && string(v) == "true" {
			return true
		}
		guarded = guarded || a.guards(o)
	}
	return !guarded
}

func (a agentSpec) guards(o object) bool {
	raw, ok := o.get("hooks")
	if !ok {
		return false
	}
	hooks, err := parseObject(raw)
	if err != nil {
		return false
	}
	pre, ok := hooks.get(a.pre)
	if !ok {
		return false
	}
	groups, err := arrayValues(pre)
	if err != nil {
		return false
	}
	for _, g := range groups {
		if a.flat {
			if a.guardEntry(g) {
				return true
			}
			continue
		}
		var group struct {
			Matcher string            `json:"matcher"`
			Hooks   []json.RawMessage `json:"hooks"`
		}
		if json.Unmarshal(g, &group) != nil || !slices.Contains([]string{"", "*", ".*"}, group.Matcher) {
			continue
		}
		if slices.ContainsFunc(group.Hooks, func(h json.RawMessage) bool { return a.guardEntry(h) }) {
			return true
		}
	}
	return false
}

func (a agentSpec) guardEntry(raw []byte) bool {
	var fields map[string]any
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	command, _ := fields["command"].(string)
	if !a.guardCommand(command) {
		return false
	}
	if m, ok := fields["matcher"].(string); ok && !slices.Contains([]string{"", "*", ".*"}, m) {
		return false
	}
	for k, want := range a.preFields {
		w, _ := json.Marshal(want)
		g, _ := json.Marshal(fields[k])
		if string(w) != string(g) {
			return false
		}
	}
	return true
}

func (a agentSpec) guardCommand(command string) bool {
	if !a.isHook(command) {
		return false
	}
	return !a.preArg && !a.eventArg || strings.HasSuffix(strings.TrimSpace(command), " "+a.pre)
}

func (a agentSpec) yamlGuards(path string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	d := parseYAMLLines(raw)
	hb, err := findHooks(path, d)
	if err != nil || hb == nil {
		return false
	}
	for _, key := range hb.keys {
		if key.name != a.pre {
			continue
		}
		for _, it := range key.items {
			if a.guardCommand(itemCommand(d, it)) && yamlItemHas(d, it, a.preFields) {
				return true
			}
		}
	}
	return false
}
