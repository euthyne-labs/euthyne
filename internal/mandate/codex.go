package mandate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	CodexSettingsPrefix = "urn:euthyne:settings:codex:"
	codexTrusted        = "trusted"
	codexFullAccess     = "danger-full-access"
	codexWorkspaceWrite = "workspace-write"
	maxRuleFiles        = 64
	rolloutChunk        = 64 << 10
	rolloutScanLimit    = 8 << 20
	codexUnknownSandbox = "unknown"
)

type CodexPaths struct {
	Home       string
	CodexHome  string
	ManagedDir string
	ProjectDir string
	Transcript string
}

func DefaultCodexPaths(projectDir string) (CodexPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return CodexPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	p := CodexPaths{Home: home, CodexHome: filepath.Join(home, ".codex"), ProjectDir: projectDir}
	if dir := os.Getenv("CODEX_HOME"); dir != "" && filepath.IsAbs(dir) {
		p.CodexHome = filepath.Clean(dir)
	}
	if runtime.GOOS != "windows" {
		p.ManagedDir = "/etc/codex"
	}
	return p, nil
}

func (p CodexPaths) UserHooks() string { return filepath.Join(p.CodexHome, "hooks.json") }

func (p CodexPaths) Prefix() string { return CodexSettingsPrefix }

func (p CodexPaths) Project() string { return p.ProjectDir }

func (p CodexPaths) configFiles() []source {
	var out []source
	if p.ManagedDir != "" {
		out = append(out,
			source{scope: ScopeManaged, id: "requirements", path: filepath.Join(p.ManagedDir, "requirements.toml")},
			source{scope: ScopeManaged, id: "managed", path: filepath.Join(p.ManagedDir, "managed_config.toml")},
		)
	}
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "project", path: filepath.Join(p.ProjectDir, ".codex", "config.toml")})
	}
	if p.CodexHome != "" {
		out = append(out, source{scope: ScopeUser, id: "user", path: filepath.Join(p.CodexHome, "config.toml")})
	}
	return out
}

func (p CodexPaths) ruleDirs() []source {
	var out []source
	if p.ProjectDir != "" {
		out = append(out, source{scope: ScopeProject, id: "rules:project", path: filepath.Join(p.ProjectDir, ".codex", "rules")})
	}
	if p.CodexHome != "" {
		out = append(out, source{scope: ScopeUser, id: "rules:user", path: filepath.Join(p.CodexHome, "rules")})
	}
	return out
}

func (p CodexPaths) Watched() []string {
	var out []string
	for _, s := range p.configFiles() {
		out = append(out, s.path)
	}
	if t, ok := p.rollout(); ok {
		out = append(out, t)
	}
	for _, d := range p.ruleDirs() {
		out = append(out, d.path)
		names, _ := ruleFiles(d.path)
		for _, n := range names {
			out = append(out, filepath.Join(d.path, n))
		}
	}
	return out
}

type codexConfig struct {
	ApprovalPolicy        any                        `toml:"approval_policy"`
	SandboxMode           string                     `toml:"sandbox_mode"`
	SandboxWorkspaceWrite *codexWorkspace            `toml:"sandbox_workspace_write"`
	MCPServers            map[string]codexMCPServer  `toml:"mcp_servers"`
	Projects              map[string]codexProjectCfg `toml:"projects"`
}

type codexWorkspace struct {
	WritableRoots []string `toml:"writable_roots"`
	NetworkAccess *bool    `toml:"network_access"`
}

type codexMCPServer struct {
	Command any                     `toml:"command"`
	URL     any                     `toml:"url"`
	Enabled *bool                   `toml:"enabled"`
	Tools   map[string]codexMCPTool `toml:"tools"`
}

type codexMCPTool struct {
	ApprovalMode string `toml:"approval_mode"`
}

type codexProjectCfg struct {
	TrustLevel string `toml:"trust_level"`
}

type codexLayer struct {
	scope string
	cfg   codexConfig
}

func (p CodexPaths) Capture() (Captured, error) {
	var c Captured
	var layers []codexLayer
	var user codexConfig
	var project *codexLayer
	var projectRaw []byte
	projectBroken := false
	for _, s := range p.configFiles() {
		raw, ok, err := readSource(s.path)
		if err != nil {
			return Captured{}, err
		}
		var cfg codexConfig
		parsed := ok && toml.Unmarshal(raw, &cfg) == nil && knownApproval(cfg.ApprovalPolicy)
		broken := !parsed && exists(s.path)
		if s.scope == ScopeProject {
			projectRaw, projectBroken = raw, broken
			if parsed {
				project = &codexLayer{scope: s.scope, cfg: cfg}
			}
			continue
		}
		c.Incomplete = c.Incomplete || broken
		if !ok {
			continue
		}
		if s.scope == ScopeUser && parsed {
			user = cfg
		}
		c.Sources = append(c.Sources, SourceRead{ID: s.id, Raw: raw})
		if parsed && s.id != "requirements" {
			layers = append(layers, codexLayer{scope: s.scope, cfg: cfg})
		}
	}
	trusted := p.ProjectDir != "" && user.Projects[p.ProjectDir].TrustLevel == codexTrusted
	if trusted {
		c.Incomplete = c.Incomplete || projectBroken
		if projectRaw != nil {
			c.Sources = append(c.Sources, SourceRead{ID: "project", Raw: projectRaw})
		}
	}
	if project != nil && trusted {
		at := len(layers)
		if len(layers) > 0 && layers[len(layers)-1].scope == ScopeUser {
			at--
		}
		layers = slices.Insert(layers, at, *project)
	}

	approval, sandbox := codexMode(layers)
	writable := []string{"."}
	var network *bool
	for _, l := range layers {
		ws := l.cfg.SandboxWorkspaceWrite
		if ws == nil {
			continue
		}
		writable = union(writable, ws.WritableRoots)
		if network == nil {
			network = ws.NetworkAccess
		}
	}
	switch turn, origin := p.turn(); origin.state {
	case policyFromRollout:
		c.Sources = append(c.Sources, SourceRead{ID: origin.id, Raw: origin.raw})
		approval = approvalName(turn.ApprovalPolicy)
		sandbox, network, writable = "", nil, []string{"."}
		if sp := turn.SandboxPolicy; sp != nil {
			sandbox, network, writable = sp.Type, sp.NetworkAccess, union([]string{"."}, sp.WritableRoots)
		}
		if approval == "" || sandbox == "" {
			c.Incomplete = true
		}
	case policyUnknown:
		c.Sources = append(c.Sources, SourceRead{ID: origin.id, Raw: origin.raw})
		c.Incomplete = true
		c.Sandbox = Sandbox{}
		approval, sandbox = "", codexUnknownSandbox
	default:
		c.Sources = append(c.Sources, SourceRead{ID: origin.id, Raw: origin.raw})
	}
	if validText(approval, 32) {
		c.DefaultMode = approval
	}
	c.Sandbox = Sandbox{Enabled: sandbox != codexFullAccess && sandbox != codexUnknownSandbox}
	if sandbox == codexWorkspaceWrite || sandbox == "" {
		if sandbox == codexWorkspaceWrite {
			c.Sandbox.Filesystem = &SandboxFiles{AllowWrite: writable}
			c.AdditionalDirectories = union(nil, writable[1:])
		}
		if network != nil && *network {
			c.Sandbox.Network = &SandboxNetwork{AllowedDomains: []string{"*"}}
		}
	}

	var lists [3]listMerger
	for _, l := range layers {
		for _, name := range sortedCodexServers(l.cfg.MCPServers) {
			srv := l.cfg.MCPServers[name]
			if slices.ContainsFunc(c.MCPServers, func(m MCPServer) bool { return m.Name == name }) {
				continue
			}
			on := srv.Enabled == nil || *srv.Enabled
			c.MCPServers = append(c.MCPServers, MCPServer{Name: name, Transport: srv.transport(), Source: l.scope, Scopes: []string{}, Enabled: &on})
			for _, tool := range sortedCodexTools(srv.Tools) {
				if srv.Tools[tool].ApprovalMode == "approve" {
					lists[0].add("mcp__" + name + "__" + tool)
				}
			}
		}
	}
	for _, d := range p.ruleDirs() {
		if d.scope == ScopeProject && !trusted {
			continue
		}
		names, truncated := ruleFiles(d.path)
		c.Incomplete = c.Incomplete || truncated
		for _, n := range names {
			path := filepath.Join(d.path, n)
			raw, ok, err := readSource(path)
			if err != nil {
				return Captured{}, err
			}
			if !ok {
				c.Incomplete = c.Incomplete || exists(path)
				continue
			}
			c.Sources = append(c.Sources, SourceRead{ID: d.id + "/" + n, Raw: raw})
			rules, err := prefixRules(string(raw))
			if err != nil {
				c.Incomplete = true
				continue
			}
			for _, r := range rules {
				lists[r.list].add(r.text)
				if d.scope == ScopeProject {
					c.Scoped = append(c.Scoped, ScopedRule{Rule: r.text, List: listNames[r.list], Scope: d.scope})
				}
			}
		}
	}
	c.Allow, c.Ask, c.Deny = lists[0].items, lists[1].items, lists[2].items
	return c, nil
}

func codexMode(layers []codexLayer) (string, string) {
	var approval, sandbox string
	for _, l := range layers {
		if approval == "" {
			approval = approvalName(l.cfg.ApprovalPolicy)
		}
		if sandbox == "" {
			sandbox = l.cfg.SandboxMode
		}
	}
	return approval, sandbox
}

type codexTurn struct {
	ApprovalPolicy any `json:"approval_policy"`
	SandboxPolicy  *struct {
		Type          string   `json:"type"`
		NetworkAccess *bool    `json:"network_access"`
		WritableRoots []string `json:"writable_roots"`
	} `json:"sandbox_policy"`
}

func (p CodexPaths) rollout() (string, bool) {
	t := filepath.Clean(p.Transcript)
	if p.Transcript == "" || p.CodexHome == "" || !strings.HasSuffix(t, ".jsonl") || !filepath.IsAbs(t) {
		return "", false
	}
	for _, dir := range []string{"sessions", "archived_sessions"} {
		if within(filepath.Join(p.CodexHome, dir), t) {
			return t, true
		}
	}
	return "", false
}

const (
	policyFromConfig = iota
	policyFromRollout
	policyUnknown
)

type policyOrigin struct {
	state int
	id    string
	raw   []byte
}

func (p CodexPaths) turn() (codexTurn, policyOrigin) {
	if p.Transcript == "" {
		return codexTurn{}, policyOrigin{state: policyFromConfig, id: "policy:config.toml", raw: []byte("no rollout named by the hook")}
	}
	path, ok := p.rollout()
	if !ok {
		return codexTurn{}, policyOrigin{state: policyUnknown, id: "policy:unknown", raw: []byte("rollout outside the Codex home")}
	}
	rel, err := filepath.Rel(p.CodexHome, path)
	if err != nil {
		rel = filepath.Base(path)
	}
	rel = filepath.ToSlash(rel)
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return codexTurn{}, policyOrigin{state: policyFromConfig, id: "policy:config.toml", raw: []byte("rollout not written yet: " + rel)}
	}
	if err != nil {
		return codexTurn{}, policyOrigin{state: policyUnknown, id: "policy:unknown", raw: []byte("rollout unreadable: " + rel)}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return codexTurn{}, policyOrigin{state: policyUnknown, id: "policy:unknown", raw: []byte("rollout unreadable: " + rel)}
	}
	line, offset, found := lastLine(f, info.Size(), rolloutScanLimit, func(l []byte) (codexTurn, bool) {
		if !bytes.Contains(l, []byte(`"turn_context"`)) {
			return codexTurn{}, false
		}
		var entry struct {
			Type    string    `json:"type"`
			Payload codexTurn `json:"payload"`
		}
		if json.Unmarshal(l, &entry) != nil || entry.Type != "turn_context" {
			return codexTurn{}, false
		}
		return entry.Payload, true
	})
	if !found {
		return codexTurn{}, policyOrigin{state: policyUnknown, id: "policy:unknown", raw: []byte("no turn_context in the last bytes of " + rel)}
	}
	return line.turn, policyOrigin{state: policyFromRollout, id: fmt.Sprintf("policy:%s@%d", rel, offset), raw: line.raw}
}

type turnLine struct {
	turn codexTurn
	raw  []byte
}

func lastLine(f io.ReaderAt, size, limit int64, match func([]byte) (codexTurn, bool)) (turnLine, int64, bool) {
	var carry []byte
	for pos := size; pos > 0 && size-pos < limit; {
		start := max(pos-rolloutChunk, 0)
		chunk := make([]byte, pos-start)
		if _, err := f.ReadAt(chunk, start); err != nil && !errors.Is(err, io.EOF) {
			return turnLine{}, 0, false
		}
		data := append(chunk, carry...)
		lines := bytes.Split(data, []byte("\n"))
		first := 0
		if start > 0 {
			first = 1
		}
		at := start + int64(len(data))
		for i := len(lines) - 1; i >= first; i-- {
			at -= int64(len(lines[i]))
			if t, ok := match(lines[i]); ok {
				return turnLine{turn: t, raw: append([]byte(nil), lines[i]...)}, at, true
			}
			at--
		}
		carry = nil
		if start > 0 {
			carry = append(carry, lines[0]...)
		}
		pos = start
	}
	return turnLine{}, 0, false
}

func knownApproval(v any) bool {
	switch v.(type) {
	case nil, string, map[string]any:
		return true
	}
	return false
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func approvalName(v any) string {
	switch p := v.(type) {
	case string:
		return p
	case map[string]any:
		keys := make([]string, 0, len(p))
		for k := range p {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if len(keys) > 0 {
			return keys[0]
		}
	}
	return ""
}

func (s codexMCPServer) transport() string {
	if u, ok := s.URL.(string); ok && u != "" {
		return "http"
	}
	if s.Command != nil {
		return "stdio"
	}
	return "unknown"
}

func sortedCodexServers(m map[string]codexMCPServer) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		if validText(n, maxNameBytes) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func sortedCodexTools(m map[string]codexMCPTool) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		if validText(n, maxNameBytes) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

func ruleFiles(dir string) ([]string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	var names []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || strings.HasPrefix(n, ".") || !strings.HasSuffix(n, ".rules") {
			continue
		}
		names = append(names, n)
	}
	slices.Sort(names)
	if len(names) > maxRuleFiles {
		return names[:maxRuleFiles], true
	}
	return names, false
}
