package mandate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	ScopeManaged = "managed"
	ScopeLocal   = "local"
	ScopeProject = "project"
	ScopeUser    = "user"

	maxSettingsBytes = 16 << 20
	maxRuleBytes     = 4096
	maxNameBytes     = 128
)

type Paths struct {
	Home         string
	UserDir      string
	GlobalConfig string
	ManagedDir   string
	ProjectDir   string
}

func DefaultPaths(projectDir string) (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, fmt.Errorf("locate home directory: %w", err)
	}
	p := Paths{Home: home, UserDir: filepath.Join(home, ".claude"), GlobalConfig: filepath.Join(home, ".claude.json"), ProjectDir: projectDir}
	if dir := os.Getenv("CLAUDE_CONFIG_DIR"); dir != "" && filepath.IsAbs(dir) {
		p.UserDir, p.GlobalConfig = dir, filepath.Join(dir, ".claude.json")
	}
	switch runtime.GOOS {
	case "darwin":
		p.ManagedDir = "/Library/Application Support/ClaudeCode"
	case "windows":
		p.ManagedDir = `C:\Program Files\ClaudeCode`
	default:
		p.ManagedDir = "/etc/claude-code"
	}
	return p, nil
}

type Source interface {
	Watched() []string
	Capture() (Captured, error)
	Prefix() string
	Project() string
}

func (p Paths) UserSettings() string { return filepath.Join(p.UserDir, "settings.json") }

func (p Paths) Capture() (Captured, error) { return Capture(p) }

func (p Paths) Prefix() string { return SettingsPrefix }

func (p Paths) Project() string { return p.ProjectDir }

func (p Paths) settingsFiles() []source {
	var out []source
	if p.ManagedDir != "" {
		names, _ := dropIns(filepath.Join(p.ManagedDir, "managed-settings.d"))
		for _, n := range slices.Backward(names) {
			out = append(out, source{scope: ScopeManaged, id: "managed.d/" + n, path: filepath.Join(p.ManagedDir, "managed-settings.d", n)})
		}
		out = append(out, source{scope: ScopeManaged, id: "managed", path: filepath.Join(p.ManagedDir, "managed-settings.json")})
	}
	if p.ProjectDir != "" {
		out = append(out,
			source{scope: ScopeLocal, id: "local", path: filepath.Join(p.ProjectDir, ".claude", "settings.local.json")},
			source{scope: ScopeProject, id: "project", path: filepath.Join(p.ProjectDir, ".claude", "settings.json")},
		)
	}
	if p.UserDir != "" {
		out = append(out, source{scope: ScopeUser, id: "user", path: p.UserSettings()})
	}
	return out
}

func (p Paths) mcpFiles() []source {
	var out []source
	if p.ManagedDir != "" {
		out = append(out, source{scope: ScopeManaged, id: "mcp:managed", path: filepath.Join(p.ManagedDir, "managed-mcp.json")})
	}
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "mcp:project", path: filepath.Join(p.ProjectDir, ".mcp.json")})
	}
	return out
}

func (p Paths) Watched() []string {
	var out []string
	for _, s := range append(p.settingsFiles(), p.mcpFiles()...) {
		out = append(out, s.path)
	}
	if p.ManagedDir != "" {
		out = append(out, filepath.Join(p.ManagedDir, "managed-settings.d"))
	}
	return out
}

type source struct {
	scope string
	id    string
	path  string
}

type SourceRead struct {
	ID  string
	Raw []byte
}

type Captured struct {
	DefaultMode           string
	DisableBypass         bool
	Allow, Ask, Deny      []string
	Scoped                []ScopedRule
	AdditionalDirectories []string
	Sandbox               Sandbox
	MCPServers            []MCPServer
	Sources               []SourceRead
	Incomplete            bool
}

type settingsFile struct {
	Permissions *struct {
		Allow                        []string `json:"allow"`
		Ask                          []string `json:"ask"`
		Deny                         []string `json:"deny"`
		DefaultMode                  string   `json:"defaultMode"`
		AdditionalDirectories        []string `json:"additionalDirectories"`
		DisableBypassPermissionsMode string   `json:"disableBypassPermissionsMode"`
	} `json:"permissions"`
	Sandbox *struct {
		Enabled                  *bool    `json:"enabled"`
		AutoAllowBashIfSandboxed *bool    `json:"autoAllowBashIfSandboxed"`
		AllowUnsandboxedCommands *bool    `json:"allowUnsandboxedCommands"`
		ExcludedCommands         []string `json:"excludedCommands"`
		Network                  *struct {
			AllowedDomains []string `json:"allowedDomains"`
			DeniedDomains  []string `json:"deniedDomains"`
		} `json:"network"`
		Filesystem *struct {
			AllowWrite []string `json:"allowWrite"`
			DenyWrite  []string `json:"denyWrite"`
			DenyRead   []string `json:"denyRead"`
		} `json:"filesystem"`
	} `json:"sandbox"`
	EnableAllProjectMcpServers *bool    `json:"enableAllProjectMcpServers"`
	EnabledMcpjsonServers      []string `json:"enabledMcpjsonServers"`
	DisabledMcpjsonServers     []string `json:"disabledMcpjsonServers"`
}

type mcpFile struct {
	MCPServers map[string]mcpServerEntry `json:"mcpServers"`
}

type mcpServerEntry struct {
	Type    string          `json:"type"`
	Command json.RawMessage `json:"command"`
	URL     json.RawMessage `json:"url"`
}

type globalConfig struct {
	MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]mcpServerEntry `json:"mcpServers"`
	} `json:"projects"`
}

type Layer struct {
	Scope string
	ID    string
	Raw   []byte
}

type Sources struct {
	Settings   []Layer
	MCP        []Layer
	Global     *Layer
	ProjectDir string
}

func Capture(p Paths) (Captured, error) {
	src := Sources{ProjectDir: p.ProjectDir}
	var err error
	if src.Settings, err = readLayers(p.settingsFiles()); err != nil {
		return Captured{}, err
	}
	if src.MCP, err = readLayers(p.mcpFiles()); err != nil {
		return Captured{}, err
	}
	if p.GlobalConfig != "" {
		global, err := readLayers([]source{{scope: ScopeUser, id: "global", path: p.GlobalConfig}})
		if err != nil {
			return Captured{}, err
		}
		if len(global) == 1 {
			src.Global = &global[0]
		}
	}
	return CaptureSources(src), nil
}

func readLayers(sources []source) ([]Layer, error) {
	var out []Layer
	for _, s := range sources {
		raw, ok, err := readSource(s.path)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, Layer{Scope: s.scope, ID: s.id, Raw: raw})
		}
	}
	return out, nil
}

func CheckSettings(raw []byte) error {
	var f settingsFile
	return json.Unmarshal(raw, &f)
}

func CaptureSources(src Sources) Captured {
	var c Captured
	var lists [3]listMerger
	var enableAll *bool
	var enabled, disabled []string
	sandboxSet := false
	for _, s := range src.Settings {
		c.Sources = append(c.Sources, SourceRead{ID: s.ID, Raw: s.Raw})
		var f settingsFile
		if err := json.Unmarshal(s.Raw, &f); err != nil {
			continue
		}
		if perms := f.Permissions; perms != nil {
			for i, rules := range [][]string{perms.Allow, perms.Ask, perms.Deny} {
				for _, r := range rules {
					if !validText(r, maxRuleBytes) {
						continue
					}
					lists[i].add(r)
					scoped := ScopedRule{Rule: r, List: listNames[i], Scope: s.Scope}
					if scopedRule(r) && !slices.Contains(c.Scoped, scoped) {
						c.Scoped = append(c.Scoped, scoped)
					}
				}
			}
			if m := perms.DefaultMode; m != "" && c.DefaultMode == "" && validText(m, 32) && modeHonoured(m, s.Scope) {
				c.DefaultMode = m
			}
			for _, d := range perms.AdditionalDirectories {
				if validText(d, maxRuleBytes) && !slices.Contains(c.AdditionalDirectories, d) {
					c.AdditionalDirectories = append(c.AdditionalDirectories, d)
				}
			}
			if perms.DisableBypassPermissionsMode == "disable" {
				c.DisableBypass = true
			}
		}
		if sb := f.Sandbox; sb != nil {
			if sb.Enabled != nil && !sandboxSet {
				c.Sandbox.Enabled, sandboxSet = *sb.Enabled, true
			}
			if sb.AutoAllowBashIfSandboxed != nil && c.Sandbox.AutoAllowBashIfSandboxed == nil {
				c.Sandbox.AutoAllowBashIfSandboxed = sb.AutoAllowBashIfSandboxed
			}
			if sb.AllowUnsandboxedCommands != nil && c.Sandbox.AllowUnsandboxedCommands == nil {
				c.Sandbox.AllowUnsandboxedCommands = sb.AllowUnsandboxedCommands
			}
			c.Sandbox.ExcludedCommands = union(c.Sandbox.ExcludedCommands, sb.ExcludedCommands)
			if sb.Network != nil {
				if c.Sandbox.Network == nil {
					c.Sandbox.Network = &SandboxNetwork{}
				}
				c.Sandbox.Network.AllowedDomains = union(c.Sandbox.Network.AllowedDomains, sb.Network.AllowedDomains)
				c.Sandbox.Network.DeniedDomains = union(c.Sandbox.Network.DeniedDomains, sb.Network.DeniedDomains)
			}
			if sb.Filesystem != nil {
				if c.Sandbox.Filesystem == nil {
					c.Sandbox.Filesystem = &SandboxFiles{}
				}
				c.Sandbox.Filesystem.AllowWrite = union(c.Sandbox.Filesystem.AllowWrite, sb.Filesystem.AllowWrite)
				c.Sandbox.Filesystem.DenyWrite = union(c.Sandbox.Filesystem.DenyWrite, sb.Filesystem.DenyWrite)
				c.Sandbox.Filesystem.DenyRead = union(c.Sandbox.Filesystem.DenyRead, sb.Filesystem.DenyRead)
			}
		}
		if f.EnableAllProjectMcpServers != nil && enableAll == nil {
			enableAll = f.EnableAllProjectMcpServers
		}
		enabled = union(enabled, f.EnabledMcpjsonServers)
		disabled = union(disabled, f.DisabledMcpjsonServers)
	}
	c.Allow, c.Ask, c.Deny = lists[0].items, lists[1].items, lists[2].items

	for _, s := range src.MCP {
		c.Sources = append(c.Sources, SourceRead{ID: s.ID, Raw: s.Raw})
		var f mcpFile
		if err := json.Unmarshal(s.Raw, &f); err != nil {
			continue
		}
		source := ScopeManaged
		if s.Scope == ScopeProject {
			source = ScopeProject
		}
		for _, name := range sortedNames(f.MCPServers) {
			server := MCPServer{Name: name, Transport: f.MCPServers[name].transport(), Source: source, Scopes: []string{}}
			if source == ScopeProject {
				on := projectServerEnabled(name, enableAll, enabled, disabled)
				server.Enabled = &on
			}
			c.MCPServers = append(c.MCPServers, server)
		}
	}
	if g := src.Global; g != nil {
		c.Sources = append(c.Sources, SourceRead{ID: g.ID, Raw: g.Raw})
		var cfg globalConfig
		if err := json.Unmarshal(g.Raw, &cfg); err == nil {
			for _, name := range sortedNames(cfg.MCPServers) {
				c.MCPServers = append(c.MCPServers, MCPServer{Name: name, Transport: cfg.MCPServers[name].transport(), Source: ScopeUser, Scopes: []string{}})
			}
			if proj, ok := cfg.Projects[src.ProjectDir]; ok && src.ProjectDir != "" {
				for _, name := range sortedNames(proj.MCPServers) {
					c.MCPServers = append(c.MCPServers, MCPServer{Name: name, Transport: proj.MCPServers[name].transport(), Source: ScopeLocal, Scopes: []string{}})
				}
			}
		}
	}
	return c
}

var listNames = [3]string{"allow", "ask", "deny"}

type listMerger struct {
	items []string
	seen  map[string]bool
}

func (l *listMerger) add(s string) bool {
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	if l.seen[s] {
		return false
	}
	l.seen[s] = true
	l.items = append(l.items, s)
	return true
}

func scopedRule(rule string) bool {
	_, spec, ok := splitRule(rule)
	return ok && strings.HasPrefix(spec, "/") && !strings.HasPrefix(spec, "//")
}

func modeHonoured(mode, scope string) bool {
	if scope == ScopeProject || scope == ScopeLocal {
		return mode != "auto" && mode != "bypassPermissions"
	}
	return true
}

func projectServerEnabled(name string, enableAll *bool, enabled, disabled []string) bool {
	if slices.Contains(disabled, name) {
		return false
	}
	return slices.Contains(enabled, name) || (enableAll != nil && *enableAll)
}

func (e mcpServerEntry) transport() string {
	switch t := strings.ToLower(e.Type); t {
	case "stdio", "sse", "http", "ws", "sdk":
		return t
	}
	if len(e.URL) > 0 && string(e.URL) != "null" {
		return "http"
	}
	if len(e.Command) > 0 && string(e.Command) != "null" {
		return "stdio"
	}
	return "unknown"
}

func sortedNames(m map[string]mcpServerEntry) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		if validText(n, maxNameBytes) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

func union(a, b []string) []string {
	for _, s := range b {
		if validText(s, maxRuleBytes) && !slices.Contains(a, s) {
			a = append(a, s)
		}
	}
	return a
}

func validText(s string, maxBytes int) bool {
	if s == "" || len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func readSource(path string) ([]byte, bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("stat settings source %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxSettingsBytes {
		return nil, false, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read settings source %s: %w", path, err)
	}
	return raw, true, nil
}

func dropIns(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".json") || e.IsDir() {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

type Stat struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Size   int64  `json:"size,omitempty"`
	ModNS  int64  `json:"mod_ns,omitempty"`
}

func StatSources(p Paths) []Stat {
	return statPaths(p.Watched())
}

func statPaths(paths []string) []Stat {
	out := make([]Stat, len(paths))
	for i, path := range paths {
		out[i] = Stat{Path: path}
		if info, err := os.Stat(path); err == nil {
			out[i] = Stat{Path: path, Exists: true, Size: info.Size(), ModNS: info.ModTime().UnixNano()}
		}
	}
	return out
}
