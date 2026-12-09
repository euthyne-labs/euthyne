package mandate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

const CursorSettingsPrefix = "urn:euthyne:settings:cursor:"

type CursorPaths struct {
	Home       string
	CursorDir  string
	ProjectDir string
}

func DefaultCursorPaths(projectDir string) (CursorPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return CursorPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	return CursorPaths{Home: home, CursorDir: filepath.Join(home, ".cursor"), ProjectDir: projectDir}, nil
}

func (p CursorPaths) UserHooks() string { return filepath.Join(p.CursorDir, "hooks.json") }

func (p CursorPaths) Prefix() string { return CursorSettingsPrefix }

func (p CursorPaths) Project() string { return p.ProjectDir }

func (p CursorPaths) configFiles() []source {
	var out []source
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "cli:project", path: filepath.Join(p.ProjectDir, ".cursor", "cli.json")})
	}
	if p.CursorDir != "" {
		out = append(out, source{scope: ScopeUser, id: "cli:user", path: filepath.Join(p.CursorDir, "cli-config.json")})
	}
	return out
}

func (p CursorPaths) mcpFiles() []source {
	var out []source
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "mcp:project", path: filepath.Join(p.ProjectDir, ".cursor", "mcp.json")})
	}
	if p.CursorDir != "" {
		out = append(out, source{scope: ScopeUser, id: "mcp:user", path: filepath.Join(p.CursorDir, "mcp.json")})
	}
	return out
}

func (p CursorPaths) Watched() []string {
	var out []string
	for _, s := range append(p.configFiles(), p.mcpFiles()...) {
		out = append(out, s.path)
	}
	return append(out, p.trustMarkers()...)
}

func (p CursorPaths) trustMarkers() []string {
	if p.CursorDir == "" {
		return nil
	}
	markers, _ := filepath.Glob(filepath.Join(p.CursorDir, "projects", "*", ".workspace-trusted"))
	return markers
}

func (p CursorPaths) workspaceTrusted() bool {
	if p.ProjectDir == "" || p.CursorDir == "" {
		return false
	}
	want := filepath.Clean(p.ProjectDir)
	for _, path := range p.trustMarkers() {
		raw, ok, err := readSource(path)
		if err != nil || !ok {
			continue
		}
		var m struct {
			WorkspacePath string `json:"workspacePath"`
		}
		if json.Unmarshal(raw, &m) == nil && m.WorkspacePath != "" && filepath.Clean(m.WorkspacePath) == want {
			return true
		}
	}
	return false
}

type cursorPermissions struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

func (p CursorPaths) Capture() (Captured, error) {
	var c Captured
	var lists [3]listMerger
	trusted := p.workspaceTrusted()
	for _, s := range p.configFiles() {
		if s.scope == ScopeProject && !trusted {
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
		var f struct {
			Permissions json.RawMessage `json:"permissions"`
		}
		if json.Unmarshal(raw, &f) != nil {
			c.Incomplete = true
			continue
		}
		perms := bytes.TrimSpace(f.Permissions)
		if len(perms) == 0 || string(perms) == "null" {
			continue
		}
		var pl cursorPermissions
		if json.Unmarshal(perms, &pl) != nil {
			c.Incomplete = true
			continue
		}
		// cli-config.json also holds the CLI's auth state, so only the permissions member is committed.
		c.Sources = append(c.Sources, SourceRead{ID: s.id, Raw: perms})
		for i, rules := range [3][]string{pl.Allow, nil, pl.Deny} {
			for _, r := range rules {
				if !validText(r, maxRuleBytes) || !lists[i].add(r) || s.scope != ScopeProject {
					continue
				}
				c.Scoped = append(c.Scoped, ScopedRule{Rule: r, List: listNames[i], Scope: s.scope})
			}
		}
	}
	c.Allow, c.Ask, c.Deny = lists[0].items, lists[1].items, lists[2].items

	for _, s := range p.mcpFiles() {
		raw, ok, err := readSource(s.path)
		if err != nil {
			return Captured{}, err
		}
		if !ok {
			c.Incomplete = c.Incomplete || exists(s.path)
			continue
		}
		c.Sources = append(c.Sources, SourceRead{ID: s.id, Raw: raw})
		var f mcpFile
		if json.Unmarshal(raw, &f) != nil {
			c.Incomplete = true
			continue
		}
		for _, name := range sortedNames(f.MCPServers) {
			if slices.ContainsFunc(c.MCPServers, func(m MCPServer) bool { return m.Name == name }) {
				continue
			}
			c.MCPServers = append(c.MCPServers, MCPServer{Name: name, Transport: f.MCPServers[name].transport(), Source: s.scope, Scopes: []string{}})
		}
	}
	return c, nil
}
