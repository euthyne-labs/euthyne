package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/spf13/cobra"
)

const (
	harnessHermes = "hermes"
	// Hermes blocks any pre_tool_call callback that outlives its 30 s plugin dispatcher timeout.
	hermesPreTimeout = 20
)

const hermesConsent = `Hermes Agent: Euthyne also records what Hermes does in the same repositories, the same way as above:
  - Hermes shell hook events: session start, turn end and finalize, prompts, tool calls (terminal,
    write_file, patch, MCP and the rest) with their status and duration, and subagents,
    with the same fields, hashes and git data
  - a salted hash of your Hermes config.yaml, so a mandate shows which configuration was in force
Hermes reports no tokens or cost to shell hooks, so Hermes receipts carry none.
Hermes runs a new hook only once you approve it, at the prompt of hermes chat or with --accept-hooks.`

var hermesAgent = agentSpec{
	harness:    harnessHermes,
	marker:     harnessHermes,
	label:      "Hermes Agent",
	pre:        "pre_tool_call",
	preArg:     true,
	preFields:  map[string]any{"fail_closed": true, "timeout": hermesPreTimeout},
	events:     []string{"on_session_start", "pre_llm_call", "pre_tool_call", "post_tool_call", "subagent_start", "subagent_stop", "on_session_end", "on_session_finalize"},
	yaml:       true,
	backupName: "hermes-config",
	trustHint:  "start hermes chat in a terminal and approve each Euthyne hook when it asks, or run hermes --accept-hooks chat once (the gateway, cron and other non-interactive runs skip hooks you have not approved)",
	consent:    hermesConsent,
	userFile: func() (string, error) {
		paths, err := capture.DefaultHermesPaths()
		if err != nil {
			return "", err
		}
		return paths.Config(), nil
	},
}

func recordHermesHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, event string) error {
	paths, err := capture.DefaultHermesPaths()
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessHermes, capture.Config{Harness: capture.HarnessHermes, Hermes: paths, Event: event})
}

var (
	yamlKeyLine  = regexp.MustCompile(`^([A-Za-z0-9_.-]+)[ \t]*:(?:[ \t]+(.*))?$`)
	yamlHooksKey = regexp.MustCompile(`^(?:"hooks"|'hooks'|hooks)[ \t]*:(?:[ \t]+(.*))?$`)
	yamlFlowCmd  = regexp.MustCompile(`(?:^|[{,])\s*command\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^,}]+)`)
)

type yamlDoc struct {
	lines    []string
	newline  string
	trailing bool
}

func parseYAMLLines(raw []byte) yamlDoc {
	d := yamlDoc{newline: "\n"}
	if bytes.Contains(raw, []byte("\r\n")) {
		d.newline = "\r\n"
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if text == "" {
		return d
	}
	d.trailing = strings.HasSuffix(text, "\n")
	d.lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	return d
}

func (d yamlDoc) bytes() []byte {
	if len(d.lines) == 0 {
		return nil
	}
	out := strings.Join(d.lines, d.newline)
	if d.trailing {
		out += d.newline
	}
	return []byte(out)
}

func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

func yamlContent(line string) bool {
	t := strings.TrimSpace(line)
	return t != "" && !strings.HasPrefix(t, "#")
}

func inlineValue(rest string) string {
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "#") {
		return ""
	}
	if i := strings.Index(rest, " #"); i >= 0 {
		rest = strings.TrimSpace(rest[:i])
	}
	return rest
}

func emptyInline(v string) bool { return v == "" || v == "~" || v == "null" || v == "{}" || v == "[]" }

type yamlKey struct {
	name    string
	line    int
	inline  string
	items   [][2]int
	itemInd int
	nested  bool
}

type hooksBlock struct {
	line     int
	inline   string
	end      int
	childInd int
	keys     []yamlKey
}

func findHooks(path string, d yamlDoc) (*hooksBlock, error) {
	unsupported := func(why string) error {
		return fmt.Errorf("%s: %s, so euthyne cannot edit its hooks safely: edit them by hand or simplify the file", path, why)
	}
	var hb *hooksBlock
	lastKey, started := "", false
	for i, l := range d.lines {
		if strings.HasPrefix(strings.TrimLeft(l, " "), "\t") {
			return nil, unsupported(fmt.Sprintf("line %d is indented with a tab", i+1))
		}
		if !yamlContent(l) || indentOf(l) > 0 {
			continue
		}
		t := strings.TrimRight(l, " ")
		switch {
		case !started && lastKey == "" && strings.HasPrefix(t, "%"):
			continue
		case !started && lastKey == "" && t == "---":
			started = true
			continue
		case t == "---" || strings.HasPrefix(t, "--- ") || t == "...":
			return nil, unsupported("it holds more than one YAML document")
		case strings.HasPrefix(t, "-") && lastKey == "":
			return nil, unsupported("its top level is not a mapping")
		case strings.HasPrefix(t, "-") && lastKey == "hooks":
			return nil, unsupported("hooks is a list, Hermes wants a mapping of events")
		case strings.HasPrefix(t, "-"):
			continue
		case lastKey == "" && (strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")):
			return nil, unsupported("its top level is a flow mapping")
		}
		started = true
		if hb != nil && hb.end == len(d.lines) {
			hb.end = i
		}
		m := yamlHooksKey.FindStringSubmatch(t)
		if m == nil {
			lastKey = "other"
			continue
		}
		if !strings.HasPrefix(t, "hooks") {
			return nil, unsupported("its hooks key is quoted")
		}
		if hb != nil {
			return nil, unsupported("it has two hooks keys")
		}
		hb = &hooksBlock{line: i, inline: inlineValue(m[1]), end: len(d.lines), childInd: -1}
		lastKey = "hooks"
	}
	if hb == nil {
		return nil, nil
	}
	if !emptyInline(hb.inline) {
		return nil, unsupported("its hooks block is written inline")
	}
	for i := hb.line + 1; i < hb.end; i++ {
		l := d.lines[i]
		if !yamlContent(l) {
			continue
		}
		t, ind := strings.TrimSpace(l), indentOf(l)
		if hb.childInd < 0 {
			if hb.inline != "" {
				return nil, unsupported("its hooks key has both an inline value and nested lines")
			}
			if strings.HasPrefix(t, "-") {
				return nil, unsupported("hooks is a list, Hermes wants a mapping of events")
			}
			hb.childInd = ind
		}
		switch {
		case ind > hb.childInd || (ind == hb.childInd && strings.HasPrefix(t, "-")):
			continue
		case ind < hb.childInd:
			return nil, unsupported(fmt.Sprintf("line %d is indented less than the rest of the hooks block", i+1))
		}
		m := yamlKeyLine.FindStringSubmatch(t)
		if m == nil {
			return nil, unsupported(fmt.Sprintf("line %d in the hooks block is not a plain event key", i+1))
		}
		hb.keys = append(hb.keys, yamlKey{name: m[1], line: i, inline: inlineValue(m[2]), itemInd: -1})
	}
	for k := range hb.keys {
		key := &hb.keys[k]
		end := hb.end
		if k+1 < len(hb.keys) {
			end = hb.keys[k+1].line
		}
		start := -1
		for i := key.line + 1; i < end; i++ {
			l := d.lines[i]
			if !yamlContent(l) {
				continue
			}
			t, ind := strings.TrimSpace(l), indentOf(l)
			if key.itemInd < 0 {
				if !strings.HasPrefix(t, "-") {
					key.nested = true
					break
				}
				key.itemInd = ind
			}
			if ind == key.itemInd && strings.HasPrefix(t, "-") {
				if start >= 0 {
					key.items = append(key.items, [2]int{start, lastContent(d, start, i)})
				}
				start = i
			}
		}
		if start >= 0 {
			key.items = append(key.items, [2]int{start, lastContent(d, start, end)})
		}
	}
	return hb, nil
}

func lastContent(d yamlDoc, start, end int) int {
	last := start
	for i := start; i < end; i++ {
		if yamlContent(d.lines[i]) {
			last = i
		}
	}
	return last
}

func itemCommand(d yamlDoc, item [2]int) string {
	first := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d.lines[item[0]]), "-"))
	if strings.HasPrefix(first, "{") {
		if m := yamlFlowCmd.FindStringSubmatch(first); m != nil {
			return yamlScalar(m[1])
		}
		return ""
	}
	candidates := []string{first}
	for i := item[0] + 1; i <= item[1]; i++ {
		candidates = append(candidates, strings.TrimSpace(d.lines[i]))
	}
	for _, c := range candidates {
		if rest, ok := strings.CutPrefix(c, "command:"); ok {
			return yamlScalar(rest)
		}
	}
	return ""
}

func yamlScalar(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, `"`):
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				var out string
				if json.Unmarshal([]byte(s[:i+1]), &out) != nil {
					return ""
				}
				return out
			}
		}
		return ""
	case strings.HasPrefix(s, "'"):
		for i := 1; i < len(s); i++ {
			if s[i] != '\'' {
				continue
			}
			if i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return strings.ReplaceAll(s[1:i], "''", "'")
		}
		return ""
	}
	return inlineValue(s)
}

func yamlQuote(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSpace(buf.String())
}

func (a agentSpec) addYAMLHooks(path string, raw []byte, command string) ([]byte, bool, error) {
	d := parseYAMLLines(raw)
	hb, err := findHooks(path, d)
	if err != nil {
		return nil, false, err
	}
	entry := func(indent int, event string) []string {
		c := command
		if a.preArg && event == a.pre {
			c += " " + event
		}
		lines := []string{strings.Repeat(" ", indent) + "- command: " + yamlQuote(c)}
		if event == a.pre {
			for _, k := range slices.Sorted(maps.Keys(a.preFields)) {
				lines = append(lines, strings.Repeat(" ", indent+2)+k+": "+fmt.Sprint(a.preFields[k]))
			}
		}
		return lines
	}
	if hb == nil {
		d.lines = append(d.lines, "hooks:")
		for _, e := range a.events {
			d.lines = append(d.lines, "  "+e+":")
			d.lines = append(d.lines, entry(4, e)...)
		}
		d.trailing = true
		return d.bytes(), true, nil
	}
	ci := 2
	if hb.childInd >= 0 {
		ci = hb.childInd
	}
	inserts := map[int][]string{}
	rewrite := map[int]string{}
	var missing []string
	for _, e := range a.events {
		i := slices.IndexFunc(hb.keys, func(k yamlKey) bool { return k.name == e })
		if i < 0 {
			missing = append(missing, strings.Repeat(" ", ci)+e+":")
			missing = append(missing, entry(ci+2, e)...)
			continue
		}
		key := hb.keys[i]
		if !emptyInline(key.inline) || (key.inline != "" && (key.nested || len(key.items) > 0)) {
			return nil, false, fmt.Errorf("%s: hooks.%s is written inline, so euthyne cannot add its hook safely: add it by hand", path, e)
		}
		if key.nested {
			return nil, false, fmt.Errorf("%s: hooks.%s is not a list of hook entries", path, e)
		}
		if slices.ContainsFunc(key.items, func(it [2]int) bool { return a.isHook(itemCommand(d, it)) }) {
			continue
		}
		ind := key.itemInd
		if ind < 0 {
			ind = ci + 2
		}
		if key.inline != "" {
			rewrite[key.line] = strings.Repeat(" ", ci) + e + ":"
		}
		inserts[key.line] = append(inserts[key.line], entry(ind, e)...)
	}
	if len(missing) == 0 && len(inserts) == 0 {
		return raw, false, nil
	}
	if hb.inline != "" {
		rewrite[hb.line] = "hooks:"
	}
	if len(missing) > 0 {
		inserts[hb.line] = append(missing, inserts[hb.line]...)
	}
	var out []string
	for i, l := range d.lines {
		if r, ok := rewrite[i]; ok {
			l = r
		}
		out = append(out, l)
		out = append(out, inserts[i]...)
	}
	d.lines = out
	return d.bytes(), true, nil
}

func (a agentSpec) removeYAMLHooks(path string, raw []byte) ([]byte, bool, error) {
	d := parseYAMLLines(raw)
	hb, err := findHooks(path, d)
	if err != nil || hb == nil {
		return raw, false, err
	}
	drop := map[int]bool{}
	removedKeys := 0
	for _, key := range hb.keys {
		ours := 0
		for _, it := range key.items {
			if !a.isHook(itemCommand(d, it)) {
				continue
			}
			ours++
			for i := it[0]; i <= it[1]; i++ {
				drop[i] = true
			}
		}
		if ours > 0 && ours == len(key.items) {
			drop[key.line] = true
			removedKeys++
		}
	}
	if len(drop) == 0 {
		return raw, false, nil
	}
	if removedKeys == len(hb.keys) {
		drop[hb.line] = true
	}
	var out []string
	for i, l := range d.lines {
		if !drop[i] {
			out = append(out, l)
		}
	}
	d.lines = out
	return d.bytes(), true, nil
}

func readYAMLFile(path string) ([]byte, bool, os.FileMode, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, 0o600, nil
	}
	if err != nil {
		return nil, false, 0, fmt.Errorf("stat %s: %w", path, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, 0, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, true, info.Mode().Perm(), nil
}

func (a agentSpec) checkYAMLHooks(path string) error {
	raw, _, _, err := readYAMLFile(path)
	if err != nil {
		return err
	}
	_, _, err = a.addYAMLHooks(path, raw, a.defaultCommand())
	return err
}

func (a agentSpec) installYAMLHooks(path, command, backups string, now time.Time) (bool, string, error) {
	raw, existed, perm, err := readYAMLFile(path)
	if err != nil {
		return false, "", err
	}
	next, changed, err := a.addYAMLHooks(path, raw, command)
	if err != nil || !changed {
		return false, "", err
	}
	backup := ""
	if existed && backups != "" {
		if backup, err = (userSettings{path: path, raw: raw, existed: true, name: a.backupName}).backup(backups, now); err != nil {
			return false, "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, "", fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	return true, backup, fsutil.WriteFileAtomic(path, next, perm)
}

func (a agentSpec) uninstallYAMLHooks(path string) (bool, error) {
	raw, existed, perm, err := readYAMLFile(path)
	if err != nil || !existed {
		return false, err
	}
	next, changed, err := a.removeYAMLHooks(path, raw)
	if err != nil || !changed {
		return false, err
	}
	return true, fsutil.WriteFileAtomic(path, next, perm)
}

func removeIfBlank(path string) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if slices.ContainsFunc(strings.Split(string(raw), "\n"), yamlContent) {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s that init created: %w", path, err)
	}
	return nil
}

func yamlItemHas(d yamlDoc, item [2]int, fields map[string]any) bool {
	for k, want := range fields {
		line := k + ": " + fmt.Sprint(want)
		found := false
		for i := item[0]; i <= item[1]; i++ {
			t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(d.lines[i]), "-"))
			if strings.HasPrefix(t, "matcher:") {
				return false
			}
			found = found || t == line
		}
		if !found {
			return false
		}
	}
	return true
}
