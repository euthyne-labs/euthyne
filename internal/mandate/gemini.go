package mandate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const (
	GeminiSettingsPrefix = "urn:euthyne:settings:gemini-cli:"
	geminiTrustFolder    = "TRUST_FOLDER"
	geminiTrustParent    = "TRUST_PARENT"
)

type GeminiPaths struct {
	Home           string
	GeminiDir      string
	SystemSettings string
	SystemDefaults string
	TrustedFolders string
	ProjectDir     string
	TrustWorkspace bool
}

func DefaultGeminiPaths(projectDir string) (GeminiPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return GeminiPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	if dir := os.Getenv("GEMINI_CLI_HOME"); dir != "" && filepath.IsAbs(dir) {
		home = filepath.Clean(dir)
	}
	p := GeminiPaths{Home: home, GeminiDir: filepath.Join(home, ".gemini"), ProjectDir: projectDir, TrustWorkspace: os.Getenv("GEMINI_CLI_TRUST_WORKSPACE") == "true"}
	switch runtime.GOOS {
	case "darwin":
		p.SystemSettings = "/Library/Application Support/GeminiCli/settings.json"
	case "windows":
		p.SystemSettings = `C:\ProgramData\gemini-cli\settings.json`
	default:
		p.SystemSettings = "/etc/gemini-cli/settings.json"
	}
	if f := os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH"); f != "" && filepath.IsAbs(f) {
		p.SystemSettings = filepath.Clean(f)
	}
	p.SystemDefaults = filepath.Join(filepath.Dir(p.SystemSettings), "system-defaults.json")
	if f := os.Getenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH"); f != "" && filepath.IsAbs(f) {
		p.SystemDefaults = filepath.Clean(f)
	}
	p.TrustedFolders = filepath.Join(p.GeminiDir, "trustedFolders.json")
	if f := os.Getenv("GEMINI_CLI_TRUSTED_FOLDERS_PATH"); f != "" && filepath.IsAbs(f) {
		p.TrustedFolders = filepath.Clean(f)
	}
	return p, nil
}

func (p GeminiPaths) UserSettings() string { return filepath.Join(p.GeminiDir, "settings.json") }

func (p GeminiPaths) Prefix() string { return GeminiSettingsPrefix }

func (p GeminiPaths) Project() string { return p.ProjectDir }

func (p GeminiPaths) settingsFiles() []source {
	var out []source
	if p.SystemSettings != "" {
		out = append(out, source{scope: ScopeManaged, id: "system", path: p.SystemSettings})
	}
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "project", path: filepath.Join(p.ProjectDir, ".gemini", "settings.json")})
	}
	if p.GeminiDir != "" {
		out = append(out, source{scope: ScopeUser, id: "user", path: p.UserSettings()})
	}
	if p.SystemDefaults != "" {
		out = append(out, source{scope: ScopeManaged, id: "system-defaults", path: p.SystemDefaults})
	}
	return out
}

func (p GeminiPaths) Watched() []string {
	var out []string
	for _, s := range p.settingsFiles() {
		out = append(out, s.path)
	}
	if p.TrustedFolders != "" {
		out = append(out, p.TrustedFolders)
	}
	return out
}

type geminiSettings struct {
	Tools *struct {
		Allowed              []string `json:"allowed"`
		Exclude              []string `json:"exclude"`
		ConfirmationRequired []string `json:"confirmationRequired"`
	} `json:"tools"`
	MCPServers map[string]geminiMCPServer `json:"mcpServers"`
	MCP        *struct {
		Allowed  []string `json:"allowed"`
		Excluded []string `json:"excluded"`
	} `json:"mcp"`
	Security *struct {
		FolderTrust *struct {
			Enabled *bool `json:"enabled"`
		} `json:"folderTrust"`
	} `json:"security"`
}

type geminiMCPServer struct {
	Command json.RawMessage `json:"command"`
	URL     json.RawMessage `json:"url"`
	HTTPURL json.RawMessage `json:"httpUrl"`
	TCP     json.RawMessage `json:"tcp"`
	Type    string          `json:"type"`
}

type geminiLayer struct {
	id    string
	scope string
	cfg   geminiSettings
}

func (p GeminiPaths) Capture() (Captured, error) {
	var c Captured
	var layers []geminiLayer
	var project *geminiLayer
	var projectRaw []byte
	projectBroken := false
	for _, s := range p.settingsFiles() {
		raw, ok, err := readSource(s.path)
		if err != nil {
			return Captured{}, err
		}
		var cfg geminiSettings
		parsed := ok && json.Unmarshal(stripJSONComments(raw), &cfg) == nil
		broken := ok && !parsed
		if s.scope == ScopeProject {
			projectRaw, projectBroken = raw, broken
			if parsed {
				project = &geminiLayer{id: s.id, scope: s.scope, cfg: cfg}
			}
			continue
		}
		c.Incomplete = c.Incomplete || broken
		if !ok {
			continue
		}
		c.Sources = append(c.Sources, SourceRead{ID: s.id, Raw: raw})
		if parsed {
			layers = append(layers, geminiLayer{id: s.id, scope: s.scope, cfg: cfg})
		}
	}
	switch {
	case projectRaw == nil:
	case !p.trusted(layers):
		c.Incomplete = true
	default:
		c.Incomplete = c.Incomplete || projectBroken
		c.Sources = append(c.Sources, SourceRead{ID: "project", Raw: projectRaw})
		if project != nil {
			at := 0
			if len(layers) > 0 && layers[0].id == "system" {
				at = 1
			}
			layers = slices.Insert(layers, at, *project)
		}
	}

	var allowed, ask []string
	var allowSet, askSet bool
	var deny listMerger
	for _, l := range layers {
		t := l.cfg.Tools
		if t == nil {
			continue
		}
		if !allowSet && t.Allowed != nil {
			allowed, allowSet = t.Allowed, true
		}
		if !askSet && t.ConfirmationRequired != nil {
			ask, askSet = t.ConfirmationRequired, true
		}
		for _, r := range t.Exclude {
			if validText(r, maxRuleBytes) {
				deny.add(r)
			}
		}
	}
	var allow, confirm listMerger
	for _, r := range allowed {
		if validText(r, maxRuleBytes) {
			allow.add(r)
		}
	}
	for _, r := range ask {
		if validText(r, maxRuleBytes) {
			confirm.add(r)
		}
	}
	c.Allow, c.Ask, c.Deny = allow.items, confirm.items, deny.items

	var mcpAllowed, mcpExcluded []string
	mcpAllowSet := false
	for _, l := range layers {
		if m := l.cfg.MCP; m != nil {
			if !mcpAllowSet && m.Allowed != nil {
				mcpAllowed, mcpAllowSet = m.Allowed, true
			}
			mcpExcluded = append(mcpExcluded, m.Excluded...)
		}
	}
	for _, l := range layers {
		for _, name := range sortedGeminiServers(l.cfg.MCPServers) {
			if slices.ContainsFunc(c.MCPServers, func(m MCPServer) bool { return m.Name == name }) {
				continue
			}
			on := !slices.Contains(mcpExcluded, name) && (!mcpAllowSet || slices.Contains(mcpAllowed, name))
			c.MCPServers = append(c.MCPServers, MCPServer{Name: name, Transport: l.cfg.MCPServers[name].transport(), Source: l.scope, Scopes: []string{}, Enabled: &on})
		}
	}
	return c, nil
}

func (p GeminiPaths) trusted(layers []geminiLayer) bool {
	if p.TrustWorkspace {
		return true
	}
	for _, l := range layers {
		if s := l.cfg.Security; s != nil && s.FolderTrust != nil && s.FolderTrust.Enabled != nil {
			if !*s.FolderTrust.Enabled {
				return true
			}
			break
		}
	}
	raw, ok, err := readSource(p.TrustedFolders)
	if err != nil || !ok {
		return false
	}
	var rules map[string]string
	if json.Unmarshal(stripJSONComments(raw), &rules) != nil {
		return false
	}
	location := realPath(p.ProjectDir)
	if location == "" {
		return false
	}
	longest, level := -1, ""
	for rule, trust := range rules {
		effective := rule
		if trust == geminiTrustParent {
			effective = filepath.Dir(rule)
		}
		if within(realPath(effective), location) && len(rule) > longest {
			longest, level = len(rule), trust
		}
	}
	return level == geminiTrustFolder || level == geminiTrustParent
}

func realPath(p string) string {
	if p == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

func (s geminiMCPServer) transport() string {
	set := func(raw json.RawMessage) bool { return len(raw) > 0 && string(raw) != "null" }
	switch {
	case set(s.HTTPURL):
		return "http"
	case set(s.URL):
		if strings.EqualFold(s.Type, "http") {
			return "http"
		}
		return "sse"
	case set(s.Command):
		return "stdio"
	case set(s.TCP):
		return "ws"
	}
	return "unknown"
}

func sortedGeminiServers(m map[string]geminiMCPServer) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		if validText(n, maxNameBytes) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func stripJSONComments(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString, escaped := false, false
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		switch {
		case inString:
			out = append(out, b)
			switch {
			case escaped:
				escaped = false
			case b == '\\':
				escaped = true
			case b == '"':
				inString = false
			}
		case b == '"':
			inString = true
			out = append(out, b)
		case b == '/' && i+1 < len(raw) && raw[i+1] == '/':
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			if i < len(raw) {
				out = append(out, '\n')
			}
		case b == '/' && i+1 < len(raw) && raw[i+1] == '*':
			end := strings.Index(string(raw[i+2:]), "*/")
			if end < 0 {
				return append(out, raw[i:]...)
			}
			out = append(out, ' ')
			i += end + 3
		default:
			out = append(out, b)
		}
	}
	return out
}
