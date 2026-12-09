package policy

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

const (
	SourceProtected = "protected"

	RuleProtectState    = "builtin:state"
	RuleProtectSettings = "builtin:settings"
	RuleProtectCLI      = "builtin:cli"
	RuleProtectDynamic  = "builtin:dynamic"
	RuleProtectUnmapped = "builtin:unmapped"

	ToolUnmapped = "euthyne:unmapped"

	ScopeEnrolledRepos = "enrolled-repos"
	ScopeAllSessions   = "all-sessions"

	maxProtectDepth = 3
)

var ProtectedRules = []string{RuleProtectState, RuleProtectSettings, RuleProtectCLI, RuleProtectDynamic}

func ProtectReason(rule string) string { return protectReasons[rule] }

var protectReasons = map[string]string{
	RuleProtectState:    "Euthyne's own state, keys and policy cache are off limits to agents",
	RuleProtectSettings: "agents cannot change their own hook settings",
	RuleProtectCLI:      "agents can only run read-only euthyne commands (status, verify, policy show, mandate show)",
	RuleProtectDynamic:  "this command builds what it runs or touches at run time, so Euthyne cannot rule out its own state or hook settings",
	RuleProtectUnmapped: "this MCP call does not name an exact server and tool, so Euthyne cannot tell which rules apply",
}

type Protection struct {
	Home     string            `json:"home,omitempty"`
	State    []string          `json:"state,omitempty"`
	Settings []string          `json:"settings,omitempty"`
	Vars     map[string]string `json:"vars,omitempty"`
	Resolved map[string]string `json:"resolved,omitempty"`
	Fold     bool              `json:"fold"`
}

type hit int

const (
	hitNone hit = iota
	hitSettingsAncestor
	hitStateAncestor
	hitSettings
	hitNamed
	hitState
)

var (
	SettingsSuffixes = []string{
		".claude/settings.json", ".claude/settings.local.json", ".codex/hooks.json", ".codex/config.toml", ".codex/requirements.toml",
		".cursor/hooks.json", ".github/hooks/euthyne.json", ".gemini/settings.json", ".agents/hooks.json", ".grok/hooks/euthyne.json",
		".opencode/plugins/euthyne.js", ".devin/hooks.json",
		".hermes/config.yaml",
	}
	cliAllowed     = [][]string{{"status"}, {"verify"}, {"version"}, {"help"}, {"mandate", "show"}, {"policy", "show"}}
	cliValueFlags  = []string{"--home", "--keystore", "--log-key", "--session"}
	cliBareFlags   = []string{"-h", "--help", "--version", "--json", "--last", "--offline", "--replay", "--refresh"}
	namesOnly      = []string{"cd", "pushd", "popd", "ls", "pwd", "echo", "printf", "which", "stat", "du", "df", "test", "[", "realpath", "readlink", "dirname", "basename", "true", "false"}
	readOnly       = []string{"cat", "head", "tail", "grep", "egrep", "fgrep", "wc", "diff", "cmp", "jq", "md5", "md5sum", "shasum", "sha256sum", "od", "hexdump", "strings"}
	argWrappers    = []string{"xargs", "parallel", "find", "fd", "watch", "entr", "flock", "timeout"}
	stateNames     = []string{".euthyne", "euthyne"}
	protectedNames = []string{".claude", ".codex", ".cursor", ".gemini", ".agents", ".grok", ".opencode", ".devin", ".github", ".hermes", "settings.json", "settings.local.json", "hooks.json", "config.toml", "requirements.toml", "euthyne.json", "euthyne.js", "config.yaml"}
	keychainTools  = []string{"security", "secret-tool", "keyring", "kwallet-query", "kwalletcli"}
	keychainDump   = []string{"dump-keychain", "export", "delete-keychain", "dump-trust-settings"}
	editTools      = []string{"Edit", "Write", "MultiEdit", "NotebookEdit"}
	readTools      = []string{"Read", "NotebookRead"}
	listTools      = []string{"Glob", "LS"}
	redirectHead   = regexp.MustCompile(`^[0-9]*(&>>|&>|>>|>\||>&|<<<|<<|<>|>|<)`)
	varRef         = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)
)

func (p Protection) norm(s string) string {
	s = filepath.Clean(s)
	if p.Fold {
		return strings.ToLower(s)
	}
	return s
}

func (p Protection) expand(w, cwd string) (string, bool) {
	w = redirectHead.ReplaceAllString(w, "")
	if w == "" {
		return "", false
	}
	switch {
	case w == "~" || strings.HasPrefix(w, "~/"):
		if p.Home == "" {
			return "", false
		}
		w = p.Home + w[1:]
	case strings.HasPrefix(w, "~"):
		return "", false
	}
	known := true
	w = varRef.ReplaceAllStringFunc(w, func(ref string) string {
		name := varRef.FindStringSubmatch(ref)[1]
		if v, ok := p.Vars[name]; ok {
			return v
		}
		known = false
		return ref
	})
	if !known {
		return "", false
	}
	if !filepath.IsAbs(w) {
		if cwd == "" {
			return "", false
		}
		w = filepath.Join(cwd, w)
	}
	return filepath.Clean(w), true
}

func (p Protection) unknownVar(w string) bool {
	for _, m := range varRef.FindAllStringSubmatch(w, -1) {
		if _, ok := p.Vars[m[1]]; !ok {
			return true
		}
	}
	return false
}

func within(dir, t string) bool {
	rel, err := filepath.Rel(dir, t)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (p Protection) classify(abs string) hit {
	best := p.classifyOne(abs)
	if r, ok := p.Resolved[abs]; ok {
		best = max(best, p.classifyOne(r))
	}
	return best
}

func (p Protection) classifyOne(abs string) hit {
	t := p.norm(abs)
	best := hitNone
	for _, root := range p.State {
		r := p.norm(root)
		switch {
		case within(r, t):
			return hitState
		case within(t, r):
			best = max(best, hitStateAncestor)
		}
	}
	for _, f := range p.Settings {
		s := p.norm(f)
		switch {
		case s == t:
			best = max(best, hitSettings)
		case within(t, s):
			best = max(best, hitSettingsAncestor)
		}
	}
	slashed := filepath.ToSlash(t)
	for _, suffix := range SettingsSuffixes {
		suffix = p.normSlash(suffix)
		if slashed == suffix || strings.HasSuffix(slashed, "/"+suffix) {
			best = max(best, hitSettings)
			continue
		}
		dirs := strings.Split(suffix, "/")
		for i := 1; i < len(dirs); i++ {
			prefix := strings.Join(dirs[:i], "/")
			if slashed == prefix || strings.HasSuffix(slashed, "/"+prefix) {
				best = max(best, hitSettingsAncestor)
			}
		}
	}
	return best
}

func (p Protection) normSlash(s string) string {
	if p.Fold {
		return strings.ToLower(s)
	}
	return s
}

func (p Protection) globHit(pattern string) hit {
	g := strings.Split(filepath.ToSlash(p.norm(pattern)), "/")
	best := hitNone
	prefixMatch := func(target string) (bool, bool) {
		ts := strings.Split(filepath.ToSlash(p.norm(target)), "/")
		n := min(len(g), len(ts))
		for i := range n {
			if ok, err := path.Match(g[i], ts[i]); err != nil || !ok {
				if g[i] != "**" {
					return false, false
				}
				return true, true
			}
		}
		return true, len(g) >= len(ts)
	}
	for _, root := range p.State {
		if ok, inside := prefixMatch(root); ok && inside {
			return hitState
		} else if ok {
			best = max(best, hitStateAncestor)
		}
	}
	for _, f := range p.Settings {
		if ok, inside := prefixMatch(f); ok && inside {
			best = max(best, hitSettings)
		} else if ok {
			best = max(best, hitSettingsAncestor)
		}
	}
	for _, suffix := range SettingsSuffixes {
		ss := strings.Split(p.normSlash(suffix), "/")
		if len(g) < len(ss) {
			continue
		}
		tail, all := g[len(g)-len(ss):], true
		for i := range ss {
			if ok, err := path.Match(tail[i], ss[i]); err != nil || !ok {
				all = false
				break
			}
		}
		if all {
			best = max(best, hitSettings)
		}
	}
	return best
}

func (p Protection) markers() ([]string, []string) {
	state := []string{".euthyne", "/.local/share/euthyne"}
	for _, root := range p.State {
		r := p.norm(root)
		state = append(state, r)
		if home := p.norm(p.Home); p.Home != "" && within(home, r) && r != home {
			state = append(state, strings.TrimPrefix(r, home))
		}
	}
	settings := make([]string, len(SettingsSuffixes))
	for i, s := range SettingsSuffixes {
		settings[i] = p.normSlash(s)
	}
	return state, settings
}

func (p Protection) marker(text string, complex bool) hit {
	low := strings.ToLower(text)
	state, settings := p.markers()
	for _, m := range state {
		if strings.Contains(low, strings.ToLower(m)) {
			return hitState
		}
	}
	for _, m := range settings {
		if strings.Contains(low, strings.ToLower(m)) {
			return hitSettings
		}
	}
	if complex && strings.Contains(low, "euthyne") {
		return hitState
	}
	return hitNone
}

type scan struct {
	p     Protection
	visit func(string)
}

func candidates(w string) []string {
	out := []string{w}
	if _, after, ok := strings.Cut(w, "="); ok {
		out = append(out, after)
	}
	if len(w) > 2 && w[0] == '-' && w[1] != '-' {
		out = append(out, w[2:])
	}
	return out
}

func dotWord(w string) bool {
	w = redirectHead.ReplaceAllString(w, "")
	return w == "." || w == ".." || strings.HasPrefix(w, "./") || strings.HasPrefix(w, "../")
}

func (s scan) word(w, cwd string) hit {
	worst := s.p.marker(w, false)
	for _, c := range candidates(w) {
		abs, ok := s.p.expand(c, cwd)
		if !ok {
			worst = max(worst, s.p.named(c))
			if s.p.unknownVar(c) {
				worst = max(worst, hitSettings)
			}
			continue
		}
		if strings.ContainsAny(c, "*?[") {
			worst = max(worst, s.p.globHit(abs))
			continue
		}
		if s.visit != nil {
			s.visit(abs)
		}
		worst = max(worst, s.p.classify(abs))
	}
	return worst
}

func (s scan) shell(cmd, origin, cwd string, depth int, moved bool) string {
	parts, complex := mandate.SplitCommand(cmd)
	if complex && dynamic(cmd) {
		return RuleProtectDynamic
	}
	if complex {
		if r := ruleOf(max(s.p.marker(cmd, true), s.p.namedText(cmd)), false, false); r != "" {
			return r
		}
	}
	assigned := false
	for _, part := range parts {
		raw, ok := mandate.ShellWords(part)
		words, script, opaque := mandate.PlainWords(part, s.p.Fold)
		if !ok || opaque {
			if r := ruleOf(max(s.p.marker(part, true), s.p.namedText(part)), false, false); r != "" {
				return r
			}
		}
		name, args := "", []string(nil)
		if len(words) > 0 {
			name, args = strings.ToLower(path.Base(words[0])), words[1:]
		}
		partCwd := cwd
		if changesDir(raw) {
			partCwd, moved = "", true
		}
		classify := func(w string) hit {
			h := s.word(w, partCwd)
			if !moved {
				return h
			}
			h = max(h, s.word(w, origin))
			for _, c := range candidates(w) {
				if relativeWord(c) {
					h = max(h, s.p.named(c))
				}
				if partCwd == "" && dotWord(c) {
					h = max(h, hitNamed)
				}
			}
			return h
		}
		for _, t := range redirectTargets(raw) {
			if h := classify(t); h >= hitSettings {
				return ruleOf(h, false, false)
			}
		}
		cli := name == "euthyne"
		if slices.Contains(keychainTools, name) {
			for _, w := range args {
				if strings.Contains(strings.ToLower(w), "euthyne") || slices.Contains(keychainDump, w) {
					return RuleProtectState
				}
			}
		}
		for _, w := range raw {
			if strings.Contains(w, "$") && (assigned || specialRef.MatchString(w)) {
				return RuleProtectDynamic
			}
		}
		redirect := mandate.HasRedirect(part)
		inspects := !redirect && (slices.Contains(readOnly, name) || slices.Contains(namesOnly, name))
		for _, w := range append(raw, words...) {
			h := classify(w)
			switch {
			case cli && (h == hitState || h == hitStateAncestor || h == hitNamed && s.p.namedState(w)):
			case h == hitState || h == hitNamed && s.p.namedState(w):
				return RuleProtectState
			case h == hitNamed:
				return RuleProtectSettings
			case h == hitStateAncestor && !slices.Contains(namesOnly, name):
				return RuleProtectState
			case (h == hitSettings || h == hitSettingsAncestor) && !inspects:
				return RuleProtectSettings
			}
		}
		if cli && (addsArgs(raw) || !cliAllowedArgs(args)) {
			return RuleProtectCLI
		}
		if !cli && !launchExempt(name, raw) && (namesEuthyne(args) || namesEuthyne(raw)) {
			return RuleProtectCLI
		}
		if script != "" {
			if depth >= maxProtectDepth {
				if r := ruleOf(max(s.p.marker(script, true), s.p.namedText(script)), false, false); r != "" {
					return r
				}
			} else if r := s.shell(script, origin, partCwd, depth+1, moved); r != "" {
				return r
			}
		}
		if name == "cd" || name == "pushd" || name == "popd" {
			moved = true
		}
		if len(words) == 0 && len(raw) > 0 || slices.Contains(varBuiltins, name) || name == "printf" && slices.Contains(args, "-v") {
			assigned = true
		}
		switch {
		case partCwd == "":
			cwd = ""
		case (name == "cd" || name == "pushd") && len(words) == 2 && plainDir(words[1]):
			if abs, ok := s.p.expand(words[1], cwd); ok {
				cwd = abs
			} else {
				cwd = ""
			}
		case name == "cd" && len(words) == 1 && s.p.Home != "":
			cwd = s.p.Home
		case name == "cd" || name == "pushd" || name == "popd":
			cwd = ""
		}
	}
	return ""
}

var (
	braceExpansion = regexp.MustCompile(`\{[^{}\s]*(,|\.\.)[^{}\s]*\}`)
	specialRef     = regexp.MustCompile(`\$([0-9@*#?!$-]|\{[^}]*[^A-Za-z0-9_}][^}]*\})`)
	varBuiltins    = []string{"read", "mapfile", "readarray", "getopts", "set", "shift", "let", "declare", "typeset", "local", "export", "readonly", "unset", "alias", "hash"}
)

func dynamic(cmd string) bool {
	if strings.ContainsAny(cmd, "$`") || braceExpansion.MatchString(cmd) {
		return true
	}
	for _, seg := range strings.FieldsFunc(cmd, func(r rune) bool { return strings.ContainsRune("\n;&|(){}", r) }) {
		if f := strings.Fields(seg); len(f) > 0 && slices.Contains([]string{"eval", "source", ".", "exec", "coproc", "trap", "fc", "builtin", "command"}, f[0]) {
			return true
		}
	}
	return false
}

func relativeWord(w string) bool {
	w = redirectHead.ReplaceAllString(w, "")
	return w != "" && !strings.HasPrefix(w, "/") && !strings.HasPrefix(w, "~") && !strings.HasPrefix(w, "$") && !strings.HasPrefix(w, "-")
}

func plainDir(w string) bool {
	return w != "" && !strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "+") && !strings.ContainsAny(w, "*?[")
}

func changesDir(raw []string) bool {
	for _, w := range raw {
		switch {
		case strings.HasPrefix(w, "--chdir"), strings.HasPrefix(w, "--directory"), strings.HasPrefix(w, "--cwd"), strings.HasPrefix(w, "--work-tree"):
			return true
		case len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.ContainsAny(w[1:], "CD"):
			return true
		}
	}
	return false
}

func redirectTargets(raw []string) []string {
	var out []string
	for i, w := range raw {
		op := redirectHead.FindString(w)
		if op == "" || strings.HasPrefix(strings.TrimLeft(op, "0123456789"), "<") && !strings.HasSuffix(op, "<>") {
			continue
		}
		if rest := w[len(op):]; rest != "" {
			out = append(out, rest)
		} else if i+1 < len(raw) {
			out = append(out, raw[i+1])
		}
	}
	return out
}

func addsArgs(raw []string) bool {
	for _, w := range raw {
		if slices.Contains(argWrappers, strings.ToLower(path.Base(w))) {
			return true
		}
	}
	return false
}

func euthyneTokens(w string) bool {
	for _, t := range strings.FieldsFunc(strings.ToLower(w), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' && r != '@'
	}) {
		if t == "euthyne" || strings.HasPrefix(t, "euthyne@") || strings.HasPrefix(t, "@euthyne") {
			return true
		}
	}
	return false
}

func namesEuthyne(words []string) bool {
	return slices.ContainsFunc(words, euthyneTokens)
}

func launchExempt(name string, raw []string) bool {
	if addsArgs(raw) {
		return false
	}
	if slices.Contains(readOnly, name) || slices.Contains(namesOnly, name) {
		return true
	}
	risky := slices.ContainsFunc(raw, func(w string) bool {
		low := strings.ToLower(w)
		return strings.HasPrefix(low, "-c") || strings.HasPrefix(low, "--config") || strings.HasPrefix(low, "-exec") || strings.HasPrefix(low, "-toolexec") ||
			strings.HasPrefix(low, "--exec") || strings.Contains(low, "!") || strings.Contains(low, "alias.") || strings.Contains(low, "core.")
	})
	switch name {
	case "git":
		return !risky && slices.Contains(gitInert, subcommand(raw, "git", gitBareFlags))
	case "go":
		return !risky && slices.Contains([]string{"build", "test", "vet", "fmt", "list", "doc", "mod"}, subcommand(raw, "go", nil))
	}
	return false
}

var gitInert = []string{"status", "add", "rm", "mv", "ls-files", "rev-parse", "log", "show", "diff", "blame"}

var gitBareFlags = []string{"--no-pager", "-P", "-p", "--paginate", "--bare", "--no-replace-objects", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs", "--no-optional-locks", "--no-lazy-fetch"}

func subcommand(raw []string, program string, bare []string) string {
	i := slices.IndexFunc(raw, func(w string) bool { return strings.ToLower(path.Base(w)) == program })
	if i < 0 {
		return ""
	}
	for _, w := range raw[i+1:] {
		switch {
		case !strings.HasPrefix(w, "-"):
			return w
		case !slices.Contains(bare, w):
			return ""
		}
	}
	return ""
}

func segments(w string) []string {
	return strings.FieldsFunc(strings.ToLower(redirectHead.ReplaceAllString(w, "")), func(r rune) bool { return r == '/' || r == '=' })
}

func nameMatches(seg string, names []string) bool {
	if strings.Trim(seg, "*?") == "" {
		return false
	}
	for _, n := range names {
		if ok, _ := path.Match(seg, n); ok || seg == n {
			return true
		}
	}
	return false
}

func (p Protection) namedText(text string) hit {
	worst := hitNone
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n;&|()<>`'\"$", r) }) {
		worst = max(worst, p.named(w))
	}
	return worst
}

func (p Protection) named(w string) hit {
	for _, seg := range segments(w) {
		if nameMatches(seg, stateNames) || nameMatches(seg, protectedNames) {
			return hitNamed
		}
	}
	return hitNone
}

func (p Protection) namedState(w string) bool {
	return slices.ContainsFunc(segments(w), func(seg string) bool { return nameMatches(seg, stateNames) })
}

func ruleOf(h hit, readable, listable bool) string {
	switch {
	case h == hitState:
		return RuleProtectState
	case h == hitStateAncestor && !listable:
		return RuleProtectState
	case h == hitNamed:
		return RuleProtectSettings
	case h == hitSettings && !readable:
		return RuleProtectSettings
	}
	return ""
}

func cliAllowedArgs(args []string) bool {
	var sub []string
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		name, _, inline := strings.Cut(a, "=")
		switch {
		case slices.Contains(cliValueFlags, name) && inline:
		case slices.Contains(cliValueFlags, a):
			i++
		case slices.Contains(cliBareFlags, a):
		case strings.HasPrefix(a, "-"):
			return false
		default:
			sub = append(sub, a)
		}
	}
	if len(sub) == 0 {
		return true
	}
	for _, allowed := range cliAllowed {
		if len(sub) >= len(allowed) && slices.Equal(sub[:len(allowed)], allowed) {
			return true
		}
	}
	return false
}

func (s scan) check(c mandate.ActionInput) string {
	switch {
	case c.Tool == ToolUnmapped:
		return RuleProtectUnmapped
	case c.Tool == "Bash" || c.Tool == "PowerShell":
		cmd, ok := c.Input["command"].(string)
		if !ok {
			return RuleProtectDynamic
		}
		return s.shell(cmd, c.Cwd, c.Cwd, 0, false)
	case slices.Contains(editTools, c.Tool):
		return ruleOf(s.target(c), false, true)
	case slices.Contains(readTools, c.Tool):
		return ruleOf(s.target(c), true, true)
	case c.Tool == "Grep":
		return ruleOf(s.target(c), true, false)
	case slices.Contains(listTools, c.Tool):
		return ruleOf(s.target(c), true, true)
	}
	return ruleOf(s.strings(c.Input, c.Cwd, 0), false, true)
}

func (s scan) target(c mandate.ActionInput) hit {
	worst := hitNone
	found := false
	for _, key := range []string{"file_path", "notebook_path", "path"} {
		if v, ok := c.Input[key].(string); ok && v != "" {
			found = true
			worst = max(worst, s.word(v, c.Cwd))
		}
	}
	if !found && (c.Tool == "Grep" || slices.Contains(listTools, c.Tool)) && c.Cwd != "" {
		worst = max(worst, s.word(c.Cwd, c.Cwd))
	}
	if v, ok := c.Input["pattern"].(string); ok && slices.Contains(listTools, c.Tool) {
		worst = max(worst, s.p.marker(v, false))
	}
	return worst
}

func (s scan) strings(v any, cwd string, depth int) hit {
	if depth > 3 {
		return hitNone
	}
	worst := hitNone
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "/") || strings.HasPrefix(x, "~") {
			worst = s.word(x, cwd)
		} else {
			worst = s.p.marker(x, false)
		}
	case map[string]any:
		for _, e := range x {
			worst = max(worst, s.strings(e, cwd, depth+1))
		}
	case []any:
		for _, e := range x {
			worst = max(worst, s.strings(e, cwd, depth+1))
		}
	}
	return worst
}

func (p Protection) Paths(checks []mandate.ActionInput) []string {
	var out []string
	s := scan{p: p, visit: func(abs string) {
		if !slices.Contains(out, abs) {
			out = append(out, abs)
		}
	}}
	for _, c := range checks {
		_ = s.check(c)
	}
	return out
}

func Protect(p Protection, checks []mandate.ActionInput) (string, bool) {
	s := scan{p: p}
	for _, c := range checks {
		if r := s.check(c); r != "" {
			return r, true
		}
	}
	return "", false
}

func protected(rule string, enforced bool) Decision {
	return Decision{Effect: EffectDeny, Rule: rule, Reason: protectReasons[rule], Source: SourceProtected, Enforced: enforced}
}

func ProtectedDecision(sub *Subject, in Input) (Decision, bool) {
	rule, ok := Protect(in.Protect, in.Checks)
	if !ok {
		return Decision{}, false
	}
	return protected(rule, sub == nil || sub.Enforcement == ModeEnforce), true
}

func (s Subject) EffectiveScope() string {
	if s.Scope == "" {
		return ScopeEnrolledRepos
	}
	return s.Scope
}
