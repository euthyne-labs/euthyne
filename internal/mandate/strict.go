package mandate

import (
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

const maxShellDepth = 3

type flagSpec struct {
	short       string
	shortArg    string
	long        []string
	longArg     []string
	argOnlyLast bool
}

var (
	shells        = []string{"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "csh", "tcsh", "ash", "yash", "posh"}
	opaqueWrapper = []string{"watch", "flock", "parallel", "chroot", "unshare", "nsenter", "su", "runuser", "sg", "strace", "ltrace", "setpriv", "systemd-run", "script", "sudoedit", "caffeinate", "firejail", "eval", "source", ".", "exec", "coproc", "trap", "fc", "ssh", "expect",
		"pkexec", "chrt", "taskset", "numactl", "prlimit", "cgexec", "cpulimit", "nocache", "unbuffer", "faketime", "proxychains", "proxychains4", "torsocks", "tsocks", "dbus-launch", "dbus-run-session", "xvfb-run", "catchsegv", "valgrind", "gdb", "perf", "rlwrap", "fakeroot", "fakechroot", "proot", "bwrap", "setarch", "linux32", "linux64", "arch", "nix-shell", "mpirun", "srun", "chpst", "softlimit", "envdir", "setuidgid", "s6-setuidgid", "daemonize", "start-stop-daemon", "at", "batch", "crontab", "sshpass", "with-contenv"}
	niceLevel = regexp.MustCompile(`^-[0-9]+$`)
	plainName = regexp.MustCompile(`^[A-Za-z0-9._/+-]+$`)

	envFlags     = flagSpec{short: "i0v", shortArg: "uC", long: []string{"--ignore-environment", "--null", "--debug"}, longArg: []string{"--unset", "--chdir"}}
	sudoFlags    = flagSpec{short: "EHnSkbPABN", shortArg: "ughpCDrtUT", long: []string{"--preserve-env", "--set-home", "--non-interactive", "--stdin", "--reset-timestamp", "--background", "--preserve-groups", "--askpass", "--bell"}, longArg: []string{"--user", "--group", "--host", "--prompt", "--close-from", "--chdir", "--role", "--type", "--other-user", "--command-timeout"}}
	doasFlags    = flagSpec{short: "n", shortArg: "u"}
	xargsFlags   = flagSpec{short: "0rtpxo", shortArg: "InPLdEsa", long: []string{"--null", "--no-run-if-empty", "--verbose", "--interactive", "--exit", "--open-tty"}, longArg: []string{"--max-args", "--max-procs", "--max-lines", "--delimiter", "--eof", "--max-chars", "--arg-file"}}
	niceFlags    = flagSpec{shortArg: "n", longArg: []string{"--adjustment"}}
	ioniceFlags  = flagSpec{short: "t", shortArg: "cnu", long: []string{"--ignore"}, longArg: []string{"--class", "--classdata", "--uid"}}
	setsidFlags  = flagSpec{short: "cfw", long: []string{"--ctty", "--fork", "--wait"}}
	commandFlags = flagSpec{short: "p"}
	timeFlags    = flagSpec{short: "pavq", shortArg: "fo", long: []string{"--portability", "--append", "--verbose", "--quiet"}, longArg: []string{"--format", "--output"}}
	timeoutFlags = flagSpec{short: "v", shortArg: "sk", long: []string{"--preserve-status", "--foreground", "--verbose"}, longArg: []string{"--signal", "--kill-after"}}
	stdbufFlags  = flagSpec{shortArg: "ioe", longArg: []string{"--input", "--output", "--error"}}
	shellFlags   = flagSpec{argOnlyLast: true, short: "abcefhkmnptuvxBCEHPTlir", shortArg: "oO", long: []string{"--norc", "--noprofile", "--login", "--posix", "--noediting", "--restricted", "--verbose"}, longArg: []string{"--rcfile", "--init-file"}}
)

func plainCommand(part string, fold bool) (string, string, bool) {
	words, script, opaque := PlainWords(part, fold)
	return strings.Join(words, " "), script, opaque
}

func PlainWords(part string, fold bool) ([]string, string, bool) {
	words, ok := shellWords(part)
	if !ok {
		return nil, "", true
	}
	for len(words) > 0 {
		w := words[0]
		if envAssign.MatchString(w) {
			words = words[1:]
			continue
		}
		if w == "[" {
			return words, "", false
		}
		if !plainName.MatchString(w) || strings.HasPrefix(w, "-") {
			return words, "", true
		}
		w = path.Base(w)
		if fold {
			w = strings.ToLower(w)
		}
		var spec *flagSpec
		switch {
		case slices.Contains(opaqueWrapper, w):
			return words, "", true
		case w == "command" || w == "builtin":
			if len(words) > 1 && (words[1] == "-v" || words[1] == "-V") {
				return words, "", false
			}
			spec = &commandFlags
		case w == "env":
			if len(words) > 1 && words[1] == "-" {
				words = words[1:]
			}
			spec = &envFlags
		case w == "sudo":
			spec = &sudoFlags
		case w == "doas":
			spec = &doasFlags
		case w == "xargs":
			spec = &xargsFlags
		case w == "nice":
			if len(words) > 1 && niceLevel.MatchString(words[1]) {
				words = words[1:]
			}
			spec = &niceFlags
		case w == "ionice":
			spec = &ioniceFlags
		case w == "setsid":
			spec = &setsidFlags
		case w == "time":
			spec = &timeFlags
		case w == "timeout":
			spec = &timeoutFlags
		case w == "stdbuf":
			spec = &stdbufFlags
		case w == "nohup" || w == "noglob" || w == "busybox":
			spec = &flagSpec{}
		case slices.Contains(shells, w):
			return shellCommand(append([]string{w}, words[1:]...))
		case w == "find" && slices.ContainsFunc(words[1:], func(a string) bool { return slices.Contains(findActions, a) }):
			return words, "", true
		default:
			words[0] = w
			return words, "", false
		}
		rest, ok := skipFlags(words[1:], *spec)
		if !ok {
			return words, "", true
		}
		if w == "timeout" {
			if len(rest) == 0 {
				return words, "", true
			}
			rest = rest[1:]
		}
		words = rest
	}
	return nil, "", false
}

func shellCommand(words []string) ([]string, string, bool) {
	plain := words
	opts := make([]string, len(words)-1)
	for i, w := range words[1:] {
		if strings.HasPrefix(w, "+") {
			w = "-" + w[1:]
		}
		opts[i] = w
	}
	rest, ok := skipFlags(opts, shellFlags)
	if !ok || len(rest) == 0 || rest[0] == "-" {
		return plain, "", true
	}
	for _, w := range opts[:len(opts)-len(rest)] {
		if strings.HasPrefix(w, "-") && !strings.HasPrefix(w, "--") && strings.Contains(w, "c") {
			return plain, rest[0], false
		}
	}
	return plain, "", false
}

func skipFlags(words []string, spec flagSpec) ([]string, bool) {
	for len(words) > 0 {
		w := words[0]
		switch {
		case w == "--":
			return words[1:], true
		case !strings.HasPrefix(w, "-") || w == "-":
			return words, true
		case strings.HasPrefix(w, "--"):
			name, _, inline := strings.Cut(w, "=")
			words = words[1:]
			switch {
			case slices.Contains(spec.long, name):
			case slices.Contains(spec.longArg, name) && inline:
			case slices.Contains(spec.longArg, name) && len(words) > 0:
				words = words[1:]
			default:
				return nil, false
			}
			continue
		}
		chars := w[1:]
		words = words[1:]
		for i := 0; i < len(chars); i++ {
			c := chars[i]
			switch {
			case strings.IndexByte(spec.short, c) >= 0:
				continue
			case strings.IndexByte(spec.shortArg, c) >= 0 && i < len(chars)-1 && !spec.argOnlyLast:
			case strings.IndexByte(spec.shortArg, c) >= 0 && i == len(chars)-1 && len(words) > 0:
				words = words[1:]
			default:
				return nil, false
			}
			break
		}
	}
	return words, true
}

func shellWords(s string) ([]string, bool) {
	var words []string
	var cur strings.Builder
	inWord, inSingle, inDouble := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case c == '\\' && i+1 < len(s):
			i++
			if s[i] != '\n' {
				cur.WriteByte(s[i])
			}
			inWord = true
		case inDouble:
			if c == '"' {
				inDouble = false
			} else {
				cur.WriteByte(c)
			}
		case c == '\'':
			inSingle, inWord = true, true
		case c == '"':
			inDouble, inWord = true, true
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, true
}

func ShellWords(s string) ([]string, bool) { return shellWords(s) }

func SplitCommand(cmd string) ([]string, bool) { return splitCommand(cmd) }

func CaseFoldingFS() bool { return caseFoldingFS() }

func HasRedirect(cmd string) bool { return hasRedirect(cmd) }

func (e evaluator) fold() bool {
	if e.a.Fold != nil {
		return *e.a.Fold
	}
	return caseFoldingFS()
}

func caseFoldingFS() bool {
	return runtime.GOOS == "darwin" || runtime.GOOS == "windows"
}

func (e evaluator) folded() evaluator {
	a := e.a
	a.Cwd, a.ProjectDir, a.Home, a.UserDir = strings.ToLower(a.Cwd), strings.ToLower(a.ProjectDir), strings.ToLower(a.Home), strings.ToLower(a.UserDir)
	e.a = a
	return e
}
