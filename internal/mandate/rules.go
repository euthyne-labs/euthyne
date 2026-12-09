package mandate

import (
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	ResultIn      = "in"
	ResultOut     = "out"
	ResultUnknown = "unknown"

	SourceHarness = "harness_decision"
	SourceRule    = "rule_match"
	SourceMode    = "mode"
	SourceNone    = "none"

	ReasonNoRule      = "no_rule"
	ReasonNoMandate   = "no_mandate"
	ReasonNoAction    = "no_action"
	ReasonCLIFlags    = "cli_flags"
	ReasonUndecidable = "not_decidable"

	listAllow = "allow"
	listAsk   = "ask"
	listDeny  = "deny"
)

type ActionInput struct {
	Tool       string
	Input      map[string]any
	Cwd        string
	ProjectDir string
	Home       string
	UserDir    string
	Mode       string
	Denied     bool
	Fold       *bool
}

type CheckResult struct {
	Result string
	Rule   string
	Source string
	Reason string
}

type match int

const (
	noMatch match = iota
	matched
	undecidable
)

var (
	editTools   = []string{"Edit", "Write", "MultiEdit", "NotebookEdit"}
	readTools   = []string{"Read", "Grep", "Glob", "LS", "NotebookRead"}
	shellTools  = []string{"Bash", "PowerShell"}
	paramRule   = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*)$`)
	envAssign   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	execWrapper = []string{"watch", "setsid", "ionice", "flock"}
	findActions = []string{"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls", "-files0-from"}
	readOnlyCmd = []string{"ls", "cat", "echo", "pwd", "head", "tail", "grep", "wc", "which", "diff", "stat", "du", "cd"}
	primaryArg  = map[string]string{"Bash": "command", "PowerShell": "command", "Read": "file_path", "Edit": "file_path", "Write": "file_path", "Grep": "path", "Glob": "path", "NotebookEdit": "notebook_path", "WebFetch": "url"}
)

func Evaluate(s *Subject, a ActionInput) CheckResult {
	if s == nil {
		return CheckResult{Result: ResultUnknown, Source: SourceNone, Reason: ReasonNoMandate}
	}
	if a.Tool == "" {
		return CheckResult{Result: ResultUnknown, Source: SourceNone, Reason: ReasonNoAction}
	}
	if !s.Rules.Verbatim && !a.Denied {
		return CheckResult{Result: ResultUnknown, Source: SourceRule, Reason: ReasonUndecidable}
	}
	e := evaluator{s: s, a: a}
	denyRule, deny := e.first(listDeny, s.Rules.Deny)
	if a.Denied {
		r := CheckResult{Result: ResultIn, Source: SourceHarness}
		if deny == matched {
			r.Rule = denyRule
		}
		return r
	}
	switch deny {
	case matched:
		return CheckResult{Result: ResultOut, Rule: denyRule, Source: SourceRule}
	case undecidable:
		return CheckResult{Result: ResultUnknown, Source: SourceRule, Reason: ReasonUndecidable}
	}
	if askRule, ask := e.first(listAsk, s.Rules.Ask); ask == matched {
		return CheckResult{Result: ResultIn, Rule: askRule, Source: SourceRule}
	}
	if rules, builtin, ok := e.allowed(); ok {
		if len(rules) == 0 && builtin {
			return CheckResult{Result: ResultIn, Source: SourceMode}
		}
		return CheckResult{Result: ResultIn, Rule: strings.Join(rules, "\n"), Source: SourceRule}
	}
	mode := a.Mode
	if mode == "" {
		mode = s.PermissionMode.Raw
	}
	switch {
	case mode == "bypassPermissions" || mode == "auto":
		return CheckResult{Result: ResultIn, Source: SourceMode}
	case slices.Contains(readTools, a.Tool) && e.insideWorkingDirs(e.target()):
		return CheckResult{Result: ResultIn, Source: SourceMode}
	case mode == "acceptEdits" && slices.Contains(editTools, a.Tool) && e.insideWorkingDirs(e.target()):
		return CheckResult{Result: ResultIn, Source: SourceMode}
	case mode == "dontAsk":
		return CheckResult{Result: ResultUnknown, Source: SourceMode, Reason: ReasonCLIFlags}
	}
	return CheckResult{Result: ResultUnknown, Source: SourceNone, Reason: ReasonNoRule}
}

type evaluator struct {
	s      *Subject
	a      ActionInput
	strict bool
}

func (e evaluator) first(list string, rules []string) (string, match) {
	result := noMatch
	for _, r := range rules {
		switch e.rule(list, r) {
		case matched:
			if e.negated(list) {
				return "", undecidable
			}
			return r, matched
		case undecidable:
			result = undecidable
		}
	}
	return "", result
}

func (e evaluator) negated(list string) bool {
	rules := e.s.Rules.Deny
	if list == listAsk {
		rules = e.s.Rules.Ask
	}
	t := e.target()
	for _, r := range rules {
		tool, spec, ok := splitRule(r)
		if !ok || !strings.HasPrefix(spec, "!") || !e.fileRuleApplies(list, tool) || t == "" {
			continue
		}
		if e.matchPath(list, r, strings.TrimPrefix(spec, "!"), t, false) == matched {
			return true
		}
	}
	return false
}

func (e evaluator) rule(list, rule string) match {
	tool, spec, hasSpec := splitRule(rule)
	if !hasSpec || spec == "*" {
		return e.bareTool(list, tool)
	}
	if strings.HasPrefix(tool, "mcp__") {
		return noMatch
	}
	if !e.toolNamed(tool) && !e.fileRuleApplies(list, tool) {
		return noMatch
	}
	if list != listAllow {
		if m := paramRule.FindStringSubmatch(spec); m != nil && m[1] != primaryArg[e.a.Tool] && !(tool == "WebFetch" && m[1] == "domain") {
			if v, present := e.a.Input[m[1]]; present {
				return boolMatch(wildcard(m[2], scalar(v)))
			}
			if !slices.Contains(shellTools, e.a.Tool) {
				return noMatch
			}
		}
	}
	switch {
	case slices.Contains(shellTools, tool):
		return e.shellRule(list, spec)
	case tool == "Read" || tool == "Edit":
		if strings.HasPrefix(spec, "!") {
			return noMatch
		}
		t := e.target()
		if t == "" {
			return undecidableUnlessAllow(list)
		}
		m := e.pathMatches(list, rule, spec, t)
		if m == noMatch && e.strict && list != listAllow && e.fold() {
			return e.folded().pathMatches(list, strings.ToLower(rule), strings.ToLower(spec), strings.ToLower(t))
		}
		return m
	case tool == "WebFetch":
		host, ok := e.host()
		domain, isDomain := strings.CutPrefix(spec, "domain:")
		if !isDomain {
			return noMatch
		}
		if !ok {
			return undecidableUnlessAllow(list)
		}
		return boolMatch(matchDomain(domain, host))
	case tool == "Agent" || tool == "Task":
		v, ok := e.a.Input["subagent_type"].(string)
		if !ok {
			return undecidableUnlessAllow(list)
		}
		return boolMatch(v == spec)
	}
	return undecidableUnlessAllow(list)
}

func (e evaluator) bareTool(list, tool string) match {
	name := e.a.Tool
	if strings.ContainsAny(tool, "*?[") {
		if list == listAllow {
			server, rest, ok := strings.Cut(strings.TrimPrefix(tool, "mcp__"), "__")
			if !strings.HasPrefix(tool, "mcp__") || !ok || strings.ContainsAny(server, "*?[") || rest == "" {
				return noMatch
			}
		}
		ok, err := path.Match(tool, name)
		return boolMatch(err == nil && ok)
	}
	if strings.HasPrefix(tool, "mcp__") && !strings.Contains(strings.TrimPrefix(tool, "mcp__"), "__") {
		return boolMatch(strings.HasPrefix(name, tool+"__"))
	}
	switch tool {
	case "Edit":
		return boolMatch(slices.Contains(editTools, name))
	case "Read":
		return boolMatch(slices.Contains(readTools, name))
	}
	return boolMatch(e.toolNamed(tool))
}

func (e evaluator) toolNamed(tool string) bool {
	if tool == e.a.Tool {
		return true
	}
	return (tool == "Agent" && e.a.Tool == "Task") || (tool == "Task" && e.a.Tool == "Agent")
}

func (e evaluator) fileRuleApplies(list, tool string) bool {
	switch tool {
	case "Edit":
		return slices.Contains(editTools, e.a.Tool)
	case "Read":
		if slices.Contains(readTools, e.a.Tool) {
			return true
		}
		return list != listAllow && slices.Contains([]string{"Edit", "Write", "MultiEdit"}, e.a.Tool)
	}
	return false
}

func (e evaluator) target() string {
	key := "file_path"
	switch e.a.Tool {
	case "NotebookEdit", "NotebookRead":
		key = "notebook_path"
	case "Grep", "Glob", "LS":
		key = "path"
	}
	for _, k := range pathLikeKeys {
		if _, ok := e.a.Input[k]; ok && k != key {
			return ""
		}
	}
	p, _ := e.a.Input[key].(string)
	if p == "" && key == "path" {
		p = e.a.Cwd
	}
	if p == "" || strings.HasPrefix(p, "~") {
		return ""
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(e.a.Cwd, p)
	}
	if e.a.Tool == "Glob" {
		return e.globRoot(filepath.Clean(p))
	}
	return filepath.Clean(p)
}

var pathLikeKeys = []string{"file_path", "notebook_path", "path", "paths", "dir", "dir_path", "directory", "target_directory", "target_file", "root", "cwd", "file", "files", "filepath", "file_paths", "folder", "working_directory", "workdir"}

const maxGlobAlternatives = 64

func (e evaluator) globRoot(base string) string {
	pattern, _ := e.a.Input["pattern"].(string)
	alts, ok := expandBraces(pattern, maxGlobAlternatives)
	if !ok {
		return ""
	}
	root := ""
	for _, alt := range alts {
		r := globRootOf(base, alt)
		if r == "" {
			return ""
		}
		root = commonDir(root, r)
	}
	return root
}

func commonDir(a, b string) string {
	if a == "" {
		return b
	}
	for !within(a, b) {
		a = filepath.Dir(a)
	}
	return a
}

func expandBraces(p string, limit int) ([]string, bool) {
	open := strings.IndexByte(p, '{')
	if open < 0 {
		return []string{p}, !strings.Contains(p, "}")
	}
	depth, end := 0, -1
	var cuts []int
	for i := open; i < len(p) && end < 0; i++ {
		switch p[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
			}
		case ',':
			if depth == 1 {
				cuts = append(cuts, i)
			}
		}
	}
	if end < 0 {
		return nil, false
	}
	var out []string
	start := open + 1
	for _, c := range append(cuts, end) {
		more, ok := expandBraces(p[:open]+p[start:c]+p[end+1:], limit)
		if !ok || len(out)+len(more) > limit {
			return nil, false
		}
		out = append(out, more...)
		start = c + 1
	}
	return out, true
}

func globRootOf(base, pattern string) string {
	segs := strings.Split(filepath.ToSlash(pattern), "/")
	for _, seg := range segs {
		if seg != ".." && strings.Contains(seg, "..") {
			return ""
		}
	}
	switch {
	case strings.HasPrefix(pattern, "~"):
		return ""
	case filepath.IsAbs(pattern):
		base = "/"
	case !slices.Contains(segs, ".."):
		return base
	}
	for i, seg := range segs {
		if strings.ContainsAny(seg, "*?[{") {
			if slices.Contains(segs[i:], "..") {
				return ""
			}
			break
		}
		base = filepath.Join(base, seg)
	}
	return filepath.Clean(base)
}

func (e evaluator) insideWorkingDirs(t string) bool {
	if t == "" {
		return false
	}
	dirs := []string{e.a.ProjectDir, e.a.Cwd}
	for _, d := range e.s.WorkingDirectories {
		switch {
		case d == "." || d == "":
			continue
		case strings.HasPrefix(d, "~/"):
			dirs = append(dirs, filepath.Join(e.a.Home, d[2:]))
		case filepath.IsAbs(d):
			dirs = append(dirs, d)
		default:
			dirs = append(dirs, filepath.Join(e.a.ProjectDir, d))
		}
	}
	for _, d := range dirs {
		if d != "" && within(d, t) {
			return true
		}
	}
	return false
}

func within(dir, t string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), t)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (e evaluator) pathMatches(list, rule, spec, t string) match {
	return e.matchPath(list, rule, spec, t, e.searchesTree(list))
}

func (e evaluator) matchPath(list, rule, spec, t string, reach bool) match {
	result := noMatch
	for _, anchor := range e.anchors(list, rule, spec) {
		m := gitignoreMatch(list, anchor.pattern, anchor.relative, anchor.dir, t)
		if m == noMatch && reach {
			m = searchReaches(anchor.pattern, anchor.relative, anchor.dir, t)
		}
		switch m {
		case matched:
			return matched
		case undecidable:
			result = undecidable
		}
	}
	return result
}

type anchoredPattern struct {
	dir      string
	pattern  string
	relative bool
}

func (e evaluator) anchors(list, rule, spec string) []anchoredPattern {
	switch {
	case strings.HasPrefix(spec, "//"):
		return []anchoredPattern{{dir: "/", pattern: spec[2:]}}
	case strings.HasPrefix(spec, "~/"):
		return []anchoredPattern{{dir: e.a.Home, pattern: spec[2:]}}
	case strings.HasPrefix(spec, "/"):
		var out []anchoredPattern
		for _, sr := range e.s.Rules.Scoped {
			if sr.Rule != rule || sr.List != list {
				continue
			}
			dir := e.a.ProjectDir
			if sr.Scope == ScopeUser {
				dir = e.a.UserDir
			}
			out = append(out, anchoredPattern{dir: dir, pattern: spec[1:]})
		}
		if len(out) == 0 {
			out = append(out, anchoredPattern{dir: e.a.ProjectDir, pattern: spec[1:]})
		}
		return out
	}
	return []anchoredPattern{{dir: e.a.Cwd, pattern: strings.TrimPrefix(spec, "./"), relative: true}}
}

var searchTools = []string{"Grep", "Glob", "LS"}

func (e evaluator) searchesTree(list string) bool {
	return e.strict && list != listAllow && slices.Contains(searchTools, e.a.Tool)
}

func searchReaches(pattern string, relative bool, anchor, t string) match {
	if anchor == "" {
		return undecidable
	}
	pattern = strings.TrimSuffix(pattern, "/")
	rel, err := filepath.Rel(anchor, t)
	if err != nil {
		return undecidable
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		if within(t, anchor) {
			return matched
		}
		return noMatch
	}
	segs := []string{}
	if rel != "." {
		segs = strings.Split(filepath.ToSlash(rel), "/")
	}
	pat := strings.Split(pattern, "/")
	for _, p := range pat {
		if _, err := path.Match(p, ""); err != nil {
			return undecidable
		}
	}
	if pattern == "" || !strings.Contains(pattern, "/") || relative {
		return matched
	}
	return boolMatch(segmentsCanReach(pat, segs))
}

func segmentsCanReach(pat, segs []string) bool {
	if len(segs) == 0 || len(pat) == 0 || pat[0] == "**" {
		return true
	}
	ok, err := path.Match(pat[0], segs[0])
	return err == nil && ok && segmentsCanReach(pat[1:], segs[1:])
}

func gitignoreMatch(list, pattern string, relative bool, anchor, t string) match {
	if anchor == "" {
		return undecidableUnlessAllow(list)
	}
	rel, err := filepath.Rel(anchor, t)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return noMatch
	}
	segs := []string{}
	if rel != "." {
		segs = strings.Split(filepath.ToSlash(rel), "/")
	}
	pattern = strings.TrimSuffix(pattern, "/")
	if pattern == "" {
		return matched
	}
	pat := strings.Split(pattern, "/")
	for _, p := range pat {
		if _, err := path.Match(p, ""); err != nil {
			if list == listAllow {
				return noMatch
			}
			return boolMatch(filepath.Join(anchor, pattern) == t)
		}
	}
	if !strings.Contains(pattern, "/") {
		for _, s := range segs {
			if ok, _ := path.Match(pattern, s); ok {
				return matched
			}
		}
		return noMatch
	}
	if relative && list != listAllow {
		dirs := slices.DeleteFunc(slices.Clone(pat), func(s string) bool { return s == "**" })
		if len(dirs) == 1 && pat[0] != "**" {
			pat = append([]string{"**"}, pat...)
		}
	}
	return boolMatch(matchSegments(pat, segs))
}

func matchSegments(pat, segs []string) bool {
	if len(pat) == 0 {
		return true
	}
	if pat[0] == "**" {
		for i := 0; i <= len(segs); i++ {
			if matchSegments(pat[1:], segs[i:]) {
				return true
			}
		}
		return false
	}
	if len(segs) == 0 {
		return false
	}
	ok, err := path.Match(pat[0], segs[0])
	return err == nil && ok && matchSegments(pat[1:], segs[1:])
}

func (e evaluator) host() (string, bool) {
	raw, ok := e.a.Input["url"].(string)
	if !ok {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), true
}

func WebDomain(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !validText(host, 253) || strings.ContainsAny(host, " /\\@?#") {
		return ""
	}
	return host
}

func matchDomain(pattern, host string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	if pattern == "*" {
		return true
	}
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok && !strings.Contains(suffix, "*") {
		return strings.HasSuffix(host, "."+suffix)
	}
	pl, hl := strings.Split(pattern, "."), strings.Split(host, ".")
	if len(pl) != len(hl) {
		return false
	}
	for i := range pl {
		if ok, err := path.Match(pl[i], hl[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

func (e evaluator) shellRule(list, spec string) match {
	cmd, ok := e.a.Input["command"].(string)
	if !ok {
		return undecidableUnlessAllow(list)
	}
	if list == listAllow {
		return noMatch
	}
	return e.shellMatch(spec, cmd, 0)
}

func (e evaluator) shellMatch(spec, cmd string, depth int) match {
	parts, complex := splitCommand(cmd)
	for i, p := range append(parts, cmd) {
		stripped, _ := stripWrappers(p, true)
		if shellPatternMatch(spec, stripped) || shellPatternMatch(spec, strings.TrimSpace(p)) {
			return matched
		}
		if !e.strict || i == len(parts) {
			continue
		}
		plain, script, opaque := plainCommand(p, e.fold())
		if shellPatternMatch(spec, plain) || e.fold() && shellPatternMatch(strings.ToLower(spec), strings.ToLower(plain)) {
			return matched
		}
		if script != "" && depth < maxShellDepth {
			switch e.shellMatch(spec, script, depth+1) {
			case matched:
				return matched
			case undecidable:
				complex = true
			}
		} else if script != "" {
			complex = true
		}
		complex = complex || opaque
	}
	if complex {
		return undecidable
	}
	return noMatch
}

func (e evaluator) allowed() ([]string, bool, bool) {
	if slices.Contains(shellTools, e.a.Tool) {
		return e.shellAllowed()
	}
	for _, r := range e.s.Rules.Allow {
		if e.rule(listAllow, r) == matched {
			return []string{r}, false, true
		}
	}
	return nil, false, false
}

func (e evaluator) shellAllowed() ([]string, bool, bool) {
	cmd, ok := e.a.Input["command"].(string)
	if !ok {
		return nil, false, false
	}
	parts, complex := splitCommand(cmd)
	if complex || len(parts) == 0 {
		return nil, false, false
	}
	var rules []string
	builtin := false
	for _, p := range parts {
		stripped, safe := stripWrappers(p, false)
		stripped = stripSafeRedirects(stripped)
		rule := ""
		if safe && !hasRedirect(stripped) {
			for _, r := range e.s.Rules.Allow {
				tool, spec, hasSpec := splitRule(r)
				if !slices.Contains(shellTools, tool) || tool != e.a.Tool {
					continue
				}
				if !hasSpec || spec == "*" {
					rule = r
					break
				}
				if strings.Contains(normalizeShellSpec(spec), "*") && cannotPrefixApprove(stripped) {
					continue
				}
				if shellPatternMatch(spec, stripped) {
					rule = r
					break
				}
			}
		}
		switch {
		case rule != "":
			if !slices.Contains(rules, rule) {
				rules = append(rules, rule)
			}
		case safe && readOnlyCommand(stripped) && e.cdInside(stripped):
			builtin = true
		default:
			return nil, false, false
		}
	}
	return rules, builtin, true
}

func (e evaluator) cdInside(cmd string) bool {
	words := strings.Fields(cmd)
	if len(words) == 0 || words[0] != "cd" {
		return true
	}
	if len(words) != 2 || strings.ContainsAny(words[1], "~$*?") {
		return false
	}
	dir := words[1]
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(e.a.Cwd, dir)
	}
	return e.insideWorkingDirs(filepath.Clean(dir))
}

func readOnlyCommand(cmd string) bool {
	words := strings.Fields(cmd)
	return len(words) > 0 && slices.Contains(readOnlyCmd, words[0]) && !strings.ContainsAny(cmd, "*?[`$") && !hasRedirect(cmd)
}

func cannotPrefixApprove(cmd string) bool {
	words := strings.Fields(cmd)
	if len(words) == 0 {
		return false
	}
	if slices.Contains(execWrapper, words[0]) {
		return true
	}
	if words[0] == "find" {
		for _, w := range words[1:] {
			if slices.Contains(findActions, w) {
				return true
			}
		}
	}
	return false
}

var safeRedirect = regexp.MustCompile(`(^|\s)([0-9]*>&[0-9]+|[0-9]*>>?\s*/dev/null|&>\s*/dev/null)(\s|$)`)

func stripSafeRedirects(cmd string) string {
	for {
		next := strings.TrimSpace(safeRedirect.ReplaceAllString(cmd, " "))
		if next == cmd {
			return next
		}
		cmd = next
	}
}

func hasRedirect(cmd string) bool {
	clean := stripSafeRedirects(cmd)
	inSingle, inDouble := false, false
	for i := 0; i < len(clean); i++ {
		switch c := clean[i]; {
		case c == '\\' && !inSingle:
			i++
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case (c == '>' || c == '<') && !inSingle && !inDouble:
			return true
		}
	}
	return false
}

func normalizeShellSpec(spec string) string {
	if p, ok := strings.CutSuffix(spec, ":*"); ok {
		return p + " *"
	}
	return spec
}

func shellPatternMatch(spec, cmd string) bool {
	spec = normalizeShellSpec(spec)
	cmd = strings.TrimSpace(cmd)
	if strings.Count(spec, "*") == 1 && strings.HasSuffix(spec, " *") && cmd == strings.TrimSuffix(spec, " *") {
		return true
	}
	return wildcard(spec, cmd)
}

func wildcard(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func splitCommand(cmd string) ([]string, bool) {
	var parts []string
	var cur strings.Builder
	complex := false
	inSingle, inDouble := false, false
	flush := func() bool {
		p := strings.TrimSpace(cur.String())
		cur.Reset()
		if p == "" {
			return false
		}
		parts = append(parts, p)
		return true
	}
	trailingOperator := false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\\' && !inSingle:
			cur.WriteByte(c)
			if i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
			}
			continue
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case inSingle:
		case c == '$' && i+1 < len(cmd) && cmd[i+1] == '{':
			end := strings.IndexByte(cmd[i:], '}')
			if end < 0 || strings.ContainsAny(cmd[i+2:i+end], "`$(") {
				complex = true
				break
			}
			cur.WriteString(cmd[i : i+end+1])
			i += end
			trailingOperator = false
			continue
		case c == '`' || (c == '$' && i+1 < len(cmd) && cmd[i+1] == '('):
			complex = true
		case inDouble:
		case (c == '<' || c == '>') && i+1 < len(cmd) && cmd[i+1] == '(':
			complex = true
		case c == '(' || c == ')' || c == '{' || c == '}':
			complex = true
		case c == '\n' || c == ';':
			flush()
			trailingOperator = false
			continue
		case c == '&' && i+1 < len(cmd) && cmd[i+1] == '&', c == '|' && i+1 < len(cmd) && cmd[i+1] == '|':
			if !flush() {
				complex = true
			}
			i++
			trailingOperator = true
			continue
		case c == '|':
			if i+1 < len(cmd) && cmd[i+1] == '&' {
				i++
			}
			flush()
			trailingOperator = false
			continue
		case c == '&' && (i > 0 && (cmd[i-1] == '>' || cmd[i-1] == '<') || i+1 < len(cmd) && cmd[i+1] == '>'):
		case c == '&':
			flush()
			trailingOperator = false
			continue
		}
		cur.WriteByte(c)
		if c != ' ' && c != '\t' {
			trailingOperator = false
		}
	}
	if inSingle || inDouble {
		complex = true
	}
	if !flush() && trailingOperator {
		complex = true
	}
	for _, p := range parts {
		w := strings.Fields(p)
		if len(w) > 0 && slices.Contains([]string{"if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac", "function", "select", "eval", "exec", "source", "."}, w[0]) {
			complex = true
		}
	}
	return parts, complex
}

func stripWrappers(part string, lenient bool) (string, bool) {
	rest := strings.TrimSpace(part)
	for {
		word, after := nextWord(rest)
		switch {
		case word == "":
			return rest, true
		case envAssign.MatchString(word):
			if !lenient {
				return rest, false
			}
			rest = after
		case word == "time" || word == "nohup" || word == "noglob":
			rest = after
			if word == "time" {
				if w, a := nextWord(rest); w == "-p" {
					rest = a
				}
			}
		case word == "command" || word == "builtin":
			if w, _ := nextWord(after); w == "-v" || w == "-V" {
				return rest, true
			}
			rest = after
		case word == "timeout":
			rest = after
			for {
				w, a := nextWord(rest)
				if !strings.HasPrefix(w, "-") {
					break
				}
				rest = a
				if (w == "-s" || w == "-k" || w == "--signal" || w == "--kill-after") && !strings.Contains(w, "=") {
					_, rest = nextWord(rest)
				}
			}
			_, rest = nextWord(rest)
		case word == "nice":
			rest = after
			if w, a := nextWord(rest); w == "-n" {
				_, rest = nextWord(a)
			} else if strings.HasPrefix(w, "-") || strings.HasPrefix(w, "--adjustment") {
				rest = a
			}
		case word == "stdbuf":
			rest = after
			for {
				w, a := nextWord(rest)
				if !strings.HasPrefix(w, "-") {
					break
				}
				rest = a
				if w == "-i" || w == "-o" || w == "-e" {
					_, rest = nextWord(rest)
				}
			}
		case word == "xargs":
			if w, _ := nextWord(after); strings.HasPrefix(w, "-") || w == "" {
				return rest, true
			}
			rest = after
		default:
			return rest, true
		}
	}
}

func nextWord(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimLeft(s[i:], " \t")
}

func splitRule(rule string) (string, string, bool) {
	open := strings.IndexByte(rule, '(')
	if open < 0 || !strings.HasSuffix(rule, ")") {
		return rule, "", false
	}
	return rule[:open], rule[open+1 : len(rule)-1], true
}

func scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return "\x00"
}

func boolMatch(ok bool) match {
	if ok {
		return matched
	}
	return noMatch
}

func undecidableUnlessAllow(list string) match {
	if list == listAllow {
		return noMatch
	}
	return undecidable
}

func NormalizeMode(raw string) string {
	switch raw {
	case "default", "manual":
		return "ask"
	case "acceptEdits":
		return "accept_edits"
	case "plan":
		return "plan"
	case "auto":
		return "auto"
	case "dontAsk":
		return "dont_ask"
	case "bypassPermissions", "never":
		return "bypass"
	case "on-request", "untrusted", "on-failure", "granular":
		return "ask"
	}
	return "unknown"
}

func ScopeFor(allow, ask []string) []Scope {
	out := make([]Scope, 0, len(allow)+len(ask))
	for _, r := range allow {
		out = append(out, Scope{Type: "euthyne_harness_rule", Actions: []string{actionOf(r)}, Identifier: r})
	}
	for _, r := range ask {
		out = append(out, Scope{Type: "euthyne_harness_rule", Actions: []string{actionOf(r)}, Identifier: r, Privileges: []string{"ask"}})
	}
	return out
}

func actionOf(rule string) string {
	tool, _, _ := splitRule(rule)
	switch {
	case slices.Contains(shellTools, tool):
		return "execute"
	case slices.Contains(readTools, tool):
		return "read"
	case slices.Contains(editTools, tool):
		return "write"
	case tool == "WebFetch":
		return "fetch"
	case tool == "WebSearch":
		return "search"
	case strings.HasPrefix(tool, "mcp__"):
		return "call"
	case tool == "Agent" || tool == "Task":
		return "delegate"
	}
	return "use"
}

type Match int

const (
	MatchNone Match = iota
	MatchHit
	MatchUndecidable
)

func MatchList(list string, rules []string, a ActionInput) (string, Match) {
	s := &Subject{Rules: Rules{Verbatim: true}}
	e := evaluator{s: s, a: a, strict: true}
	switch list {
	case listAllow:
		s.Rules.Allow = rules
		hits, _, ok := e.allowed()
		if ok && len(hits) > 0 {
			return hits[0], MatchHit
		}
		return "", MatchNone
	case listAsk:
		s.Rules.Ask = rules
	case listDeny:
		s.Rules.Deny = rules
	default:
		return "", MatchUndecidable
	}
	rule, m := e.first(list, rules)
	return rule, Match(m)
}

func ValidRule(rule string) bool {
	if !validText(rule, 4096) {
		return false
	}
	tool, spec, hasSpec := splitRule(rule)
	if tool == "" || strings.ContainsAny(tool, " ()") {
		return false
	}
	return !hasSpec || spec != ""
}
