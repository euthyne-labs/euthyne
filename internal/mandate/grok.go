package mandate

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/BurntSushi/toml"
)

const GrokSettingsPrefix = "urn:euthyne:settings:grok-build:"

type GrokPaths struct {
	Home       string
	GrokHome   string
	ManagedDir string
	ProjectDir string
	Claude     Paths
}

func DefaultGrokPaths(projectDir string) (GrokPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return GrokPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	p := GrokPaths{Home: home, GrokHome: filepath.Join(home, ".grok"), ProjectDir: projectDir}
	if dir := os.Getenv("GROK_HOME"); dir != "" && filepath.IsAbs(dir) {
		p.GrokHome = filepath.Clean(dir)
	}
	if runtime.GOOS != "windows" {
		p.ManagedDir = "/etc/grok"
	}
	if p.Claude, err = DefaultPaths(projectDir); err != nil {
		return GrokPaths{}, err
	}
	return p, nil
}

func (p GrokPaths) UserHooks() string { return filepath.Join(p.GrokHome, "hooks", "euthyne.json") }

func (p GrokPaths) Prefix() string { return GrokSettingsPrefix }

func (p GrokPaths) Project() string { return p.ProjectDir }

func (p GrokPaths) configFiles() []source {
	var out []source
	if p.ManagedDir != "" {
		out = append(out, source{scope: ScopeManaged, id: "system-managed", path: filepath.Join(p.ManagedDir, "managed_config.toml")})
	}
	if p.GrokHome != "" {
		out = append(out,
			source{scope: ScopeManaged, id: "managed", path: filepath.Join(p.GrokHome, "managed_config.toml")},
			source{scope: ScopeUser, id: "config", path: filepath.Join(p.GrokHome, "config.toml")},
		)
	}
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "project", path: filepath.Join(p.ProjectDir, ".grok", "config.toml")})
	}
	if p.GrokHome != "" {
		out = append(out, source{scope: ScopeManaged, id: "requirements", path: filepath.Join(p.GrokHome, "requirements.toml")})
	}
	if p.ManagedDir != "" {
		out = append(out, source{scope: ScopeManaged, id: "system-requirements", path: filepath.Join(p.ManagedDir, "requirements.toml")})
	}
	return out
}

func (p GrokPaths) claudeCompat() bool { return p.Claude.UserDir != "" }

func (p GrokPaths) Watched() []string {
	var out []string
	for _, s := range p.configFiles() {
		out = append(out, s.path)
	}
	if p.GrokHome != "" {
		out = append(out, filepath.Join(p.GrokHome, "trusted_folders.toml"))
	}
	if p.claudeCompat() {
		claude := p.Claude
		claude.ProjectDir = p.ProjectDir
		out = append(out, claude.Watched()...)
	}
	return out
}

type grokConfig struct {
	UI struct {
		PermissionMode string `toml:"permission_mode"`
	} `toml:"ui"`
	Permission struct {
		Allow []string         `toml:"allow"`
		Ask   []string         `toml:"ask"`
		Deny  []string         `toml:"deny"`
		Rules []map[string]any `toml:"rules"`
	} `toml:"permission"`
	Sandbox struct {
		Profile string `toml:"profile"`
	} `toml:"sandbox"`
	MCPServers map[string]codexMCPServer `toml:"mcp_servers"`
}

var grokModes = map[string]string{
	"default":        "default",
	"ask":            "default",
	"auto":           "auto",
	"always-approve": "bypassPermissions",
}

type grokTrust struct {
	Folders map[string]struct {
		Trusted bool `toml:"trusted"`
	} `toml:"folders"`
}

func (p GrokPaths) trusted() bool {
	if p.ProjectDir == "" {
		return false
	}
	if os.Getenv("GROK_FOLDER_TRUST") == "0" {
		return true
	}
	raw, ok, err := readSource(filepath.Join(p.GrokHome, "trusted_folders.toml"))
	if err != nil || !ok {
		return false
	}
	var t grokTrust
	if toml.Unmarshal(raw, &t) != nil {
		return false
	}
	project := filepath.Clean(p.ProjectDir)
	for dir, f := range t.Folders {
		if !f.Trusted || !filepath.IsAbs(dir) {
			continue
		}
		if dir = filepath.Clean(dir); dir == project || within(dir, project) {
			return true
		}
	}
	return false
}

func (p GrokPaths) Capture() (Captured, error) {
	var c Captured
	var lists [3]listMerger
	mode, profile := "", ""
	trusted := p.trusted()
	for _, s := range p.configFiles() {
		if s.scope == ScopeProject && !trusted {
			c.Incomplete = c.Incomplete || exists(s.path)
			continue
		}
		raw, ok, err := readSource(s.path)
		if err != nil {
			return Captured{}, err
		}
		if !ok {
			c.Incomplete = c.Incomplete || exists(s.path)
			continue
		}
		c.Sources = append(c.Sources, SourceRead{ID: s.id, Raw: raw})
		var cfg grokConfig
		if toml.Unmarshal(raw, &cfg) != nil {
			c.Incomplete = true
			continue
		}
		if len(cfg.Permission.Rules) > 0 {
			c.Incomplete = true
		}
		for i, rules := range [][]string{cfg.Permission.Allow, cfg.Permission.Ask, cfg.Permission.Deny} {
			for _, r := range rules {
				if !validText(r, maxRuleBytes) {
					continue
				}
				lists[i].add(r)
				scoped := ScopedRule{Rule: r, List: listNames[i], Scope: s.scope}
				if s.scope == ScopeProject && scopedRule(r) && !slices.Contains(c.Scoped, scoped) {
					c.Scoped = append(c.Scoped, scoped)
				}
			}
		}
		for _, name := range sortedCodexServers(cfg.MCPServers) {
			if slices.ContainsFunc(c.MCPServers, func(m MCPServer) bool { return m.Name == name }) {
				continue
			}
			srv := cfg.MCPServers[name]
			on := srv.Enabled == nil || *srv.Enabled
			c.MCPServers = append(c.MCPServers, MCPServer{Name: name, Transport: srv.transport(), Source: s.scope, Scopes: []string{}, Enabled: &on})
		}
		if s.scope == ScopeProject {
			continue
		}
		if m := cfg.UI.PermissionMode; m != "" {
			mode = m
		}
		if v := cfg.Sandbox.Profile; v != "" {
			profile = v
		}
	}
	if v := os.Getenv("GROK_SANDBOX"); v != "" {
		profile = v
	}
	if mode != "" {
		if m, ok := grokModes[mode]; ok {
			c.DefaultMode = m
		} else if validText(mode, 32) {
			c.DefaultMode = mode
		}
	}
	c.Sandbox = Sandbox{Enabled: profile != "" && profile != "off"}
	if p.claudeCompat() {
		claude := p.Claude
		claude.ProjectDir = p.ProjectDir
		cc, err := claude.Capture()
		if err != nil {
			return Captured{}, err
		}
		for _, s := range cc.Sources {
			c.Sources = append(c.Sources, SourceRead{ID: "claude:" + s.ID, Raw: s.Raw})
		}
		for i, rules := range [][]string{cc.Allow, cc.Ask, cc.Deny} {
			for _, r := range rules {
				lists[i].add(r)
			}
		}
		for _, s := range cc.Scoped {
			if !slices.Contains(c.Scoped, s) {
				c.Scoped = append(c.Scoped, s)
			}
		}
		for _, m := range cc.MCPServers {
			if !slices.ContainsFunc(c.MCPServers, func(x MCPServer) bool { return x.Name == m.Name }) {
				c.MCPServers = append(c.MCPServers, m)
			}
		}
		if c.DefaultMode == "" {
			c.DefaultMode = cc.DefaultMode
		}
		c.Incomplete = c.Incomplete || cc.Incomplete
	}
	c.Allow, c.Ask, c.Deny = lists[0].items, lists[1].items, lists[2].items
	return c, nil
}
