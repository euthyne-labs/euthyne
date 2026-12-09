package mandate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	OpenCodeSettingsPrefix = "urn:euthyne:settings:opencode:"
	openCodeAllow          = "allow"
	openCodeAsk            = "ask"
	openCodeDeny           = "deny"
)

type OpenCodePaths struct {
	Home       string
	ConfigDir  string
	ConfigFile string
	ExtraDir   string
	Inline     string
	ProjectDir string
	NoProject  bool
}

func DefaultOpenCodePaths(projectDir string) (OpenCodePaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return OpenCodePaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	config := filepath.Join(home, ".config")
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" && filepath.IsAbs(dir) {
		config = filepath.Clean(dir)
	}
	p := OpenCodePaths{Home: home, ConfigDir: filepath.Join(config, "opencode"), ProjectDir: projectDir, Inline: os.Getenv("OPENCODE_CONFIG_CONTENT")}
	switch strings.ToLower(os.Getenv("OPENCODE_DISABLE_PROJECT_CONFIG")) {
	case "1", "true":
		p.NoProject = true
	}
	if f := os.Getenv("OPENCODE_CONFIG"); f != "" && filepath.IsAbs(f) {
		p.ConfigFile = filepath.Clean(f)
	}
	if d := os.Getenv("OPENCODE_CONFIG_DIR"); d != "" && filepath.IsAbs(d) {
		p.ExtraDir = filepath.Clean(d)
	}
	return p, nil
}

func (p OpenCodePaths) UserPlugin() string {
	return filepath.Join(p.ConfigDir, "plugins", "euthyne.js")
}

func (p OpenCodePaths) Prefix() string { return OpenCodeSettingsPrefix }

func (p OpenCodePaths) Project() string { return p.ProjectDir }

func (p OpenCodePaths) configFiles() []source {
	names := []string{"opencode.json", "opencode.jsonc", "config.json"}
	var out []source
	if p.ConfigDir != "" {
		for _, n := range names {
			out = append(out, source{scope: ScopeUser, id: "user:" + n, path: filepath.Join(p.ConfigDir, n)})
		}
	}
	if p.ConfigFile != "" {
		out = append(out, source{scope: ScopeUser, id: "custom", path: p.ConfigFile})
	}
	if p.ProjectDir != "" && !p.NoProject {
		for _, n := range names[:2] {
			out = append(out, source{scope: ScopeProject, id: "project:" + n, path: filepath.Join(p.ProjectDir, n)})
		}
		for _, n := range names[:2] {
			out = append(out, source{scope: ScopeProject, id: "project:.opencode/" + n, path: filepath.Join(p.ProjectDir, ".opencode", n)})
		}
	}
	if p.ExtraDir != "" {
		for _, n := range names[:2] {
			out = append(out, source{scope: ScopeUser, id: "dir:" + n, path: filepath.Join(p.ExtraDir, n)})
		}
	}
	return out
}

func (p OpenCodePaths) Watched() []string {
	var out []string
	for _, s := range p.configFiles() {
		out = append(out, s.path)
	}
	return out
}

type openCodeConfig struct {
	Permission json.RawMessage        `json:"permission"`
	MCP        map[string]openCodeMCP `json:"mcp"`
}

type openCodeMCP struct {
	Type    string `json:"type"`
	Enabled *bool  `json:"enabled"`
}

type openCodeRule struct {
	tool     string
	action   string
	patterns []openCodePattern
}

type openCodePattern struct {
	pattern string
	action  string
}

type openCodeLayer struct {
	scope string
	raw   []byte
}

func (p OpenCodePaths) Capture() (Captured, error) {
	c := Captured{Incomplete: true}
	var layers []openCodeLayer
	for _, s := range p.configFiles() {
		raw, ok, err := readSource(s.path)
		if err != nil {
			return Captured{}, err
		}
		if !ok {
			continue
		}
		c.Sources = append(c.Sources, SourceRead{ID: s.id, Raw: raw})
		layers = append(layers, openCodeLayer{scope: s.scope, raw: raw})
	}
	if p.Inline != "" {
		c.Sources = append(c.Sources, SourceRead{ID: "inline", Raw: []byte(p.Inline)})
		layers = append(layers, openCodeLayer{scope: ScopeLocal, raw: []byte(p.Inline)})
	}
	var rules []openCodeRule
	servers := map[string]MCPServer{}
	for _, l := range layers {
		var cfg openCodeConfig
		if json.Unmarshal(stripJSONC(l.raw), &cfg) != nil {
			continue
		}
		rules = mergePermission(rules, cfg.Permission)
		for name, srv := range cfg.MCP {
			if !validText(name, maxRuleBytes) {
				continue
			}
			on := srv.Enabled == nil || *srv.Enabled
			servers[name] = MCPServer{Name: name, Transport: openCodeTransport(srv.Type), Source: l.scope, Scopes: []string{}, Enabled: &on}
		}
	}
	for _, r := range rules {
		if r.action != "" {
			c.add(r.action, r.tool)
		}
		for _, pat := range r.patterns {
			c.add(pat.action, r.tool+"("+pat.pattern+")")
		}
	}
	names := make([]string, 0, len(servers))
	for n := range servers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c.MCPServers = append(c.MCPServers, servers[n])
	}
	return c, nil
}

func (c *Captured) add(action, rule string) {
	if !validText(rule, maxRuleBytes) {
		return
	}
	switch action {
	case openCodeAllow:
		c.Allow = append(c.Allow, rule)
	case openCodeAsk:
		c.Ask = append(c.Ask, rule)
	case openCodeDeny:
		c.Deny = append(c.Deny, rule)
	}
}

func openCodeTransport(t string) string {
	switch t {
	case "local":
		return "stdio"
	case "remote":
		return "http"
	}
	return "unknown"
}

func mergePermission(rules []openCodeRule, raw json.RawMessage) []openCodeRule {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return rules
	}
	var all string
	if json.Unmarshal(raw, &all) == nil {
		return setRule(rules, openCodeRule{tool: "*", action: all})
	}
	members, err := orderedMembers(raw)
	if err != nil {
		return rules
	}
	for _, m := range members {
		var action string
		if json.Unmarshal(m.value, &action) == nil {
			rules = setRule(rules, openCodeRule{tool: m.key, action: action})
			continue
		}
		patterns, err := orderedMembers(m.value)
		if err != nil {
			continue
		}
		i := slices.IndexFunc(rules, func(r openCodeRule) bool { return r.tool == m.key })
		if i < 0 || rules[i].action != "" {
			rules = setRule(rules, openCodeRule{tool: m.key})
			i = slices.IndexFunc(rules, func(r openCodeRule) bool { return r.tool == m.key })
		}
		for _, pm := range patterns {
			var a string
			if json.Unmarshal(pm.value, &a) != nil {
				continue
			}
			j := slices.IndexFunc(rules[i].patterns, func(p openCodePattern) bool { return p.pattern == pm.key })
			if j < 0 {
				rules[i].patterns = append(rules[i].patterns, openCodePattern{pattern: pm.key, action: a})
			} else {
				rules[i].patterns[j].action = a
			}
		}
	}
	return rules
}

func setRule(rules []openCodeRule, r openCodeRule) []openCodeRule {
	if i := slices.IndexFunc(rules, func(x openCodeRule) bool { return x.tool == r.tool }); i >= 0 {
		rules[i] = r
		return rules
	}
	return append(rules, r)
}

type orderedMember struct {
	key   string
	value json.RawMessage
}

func orderedMembers(raw json.RawMessage) ([]orderedMember, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	var out []orderedMember
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := k.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, orderedMember{key: key, value: v})
	}
	return out, nil
}

func stripJSONC(raw []byte) []byte {
	return dropTrailingCommas(dropComments(raw))
}

func scanJSONC(raw []byte, visit func(i int, inString bool) int) {
	inString, escaped := false, false
	for i := 0; i < len(raw); i++ {
		if inString {
			switch {
			case escaped:
				escaped = false
			case raw[i] == '\\':
				escaped = true
			case raw[i] == '"':
				inString = false
			}
			visit(i, true)
			continue
		}
		if raw[i] == '"' {
			inString = true
			visit(i, true)
			continue
		}
		i = visit(i, false)
	}
}

func dropComments(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	scanJSONC(raw, func(i int, inString bool) int {
		switch {
		case inString:
		case bytes.HasPrefix(raw[i:], []byte("//")):
			end := bytes.IndexByte(raw[i:], '\n')
			if end < 0 {
				return len(raw)
			}
			out = append(out, '\n')
			return i + end
		case bytes.HasPrefix(raw[i:], []byte("/*")):
			end := bytes.Index(raw[i+2:], []byte("*/"))
			if end < 0 {
				return len(raw)
			}
			out = append(out, ' ')
			return i + end + 3
		}
		out = append(out, raw[i])
		return i
	})
	return out
}

func dropTrailingCommas(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	scanJSONC(raw, func(i int, inString bool) int {
		if !inString && raw[i] == ',' {
			next := bytes.TrimLeft(raw[i+1:], " \t\r\n")
			if len(next) > 0 && (next[0] == '}' || next[0] == ']') {
				return i
			}
		}
		out = append(out, raw[i])
		return i
	})
	return out
}
