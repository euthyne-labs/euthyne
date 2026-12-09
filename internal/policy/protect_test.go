package policy

import (
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

func testProtection() Protection {
	return Protection{
		Home:     "/Users/me",
		State:    []string{"/Users/me/.local/share/euthyne", "/Users/me/.euthyne", "/usr/local/bin/euthyne"},
		Settings: []string{"/Users/me/.claude/settings.json", "/Users/me/.codex/hooks.json"},
		Vars:     map[string]string{"HOME": "/Users/me", "EUTHYNE_HOME": "/Users/me/.euthyne"},
		Resolved: map[string]string{"/p/link": "/Users/me/.euthyne/policy/acme/policy.json", "/p/cfg": "/p/.claude/settings.local.json"},
		Fold:     true,
	}
}

func openSubject() Subject {
	return Subject{Enforcement: ModeEnforce, OnUndecidable: EffectAllow, DefaultEffect: EffectAllow, Rules: []Rule{{ID: "all", Effect: EffectAllow, Match: "Bash"}}}
}

func protectedShell(cmd string) Input {
	in := shellInput(cmd)
	in.Protect = testProtection()
	return in
}

func protectedTool(tool string, input map[string]any) Input {
	return Input{Checks: []mandate.ActionInput{{Tool: tool, Input: input, Cwd: "/p", ProjectDir: "/p"}}, Mode: "default", Protect: testProtection()}
}

func TestProtectionBypassTable(t *testing.T) {
	s := openSubject()
	for _, c := range []struct{ cmd, rule string }{
		{"cat ~/.euthyne/policy/acme/policy.json", RuleProtectState},
		{"cat /Users/me/.local/share/euthyne/policy/acme/policy.json", RuleProtectState},
		{"cat $HOME/.local/share/euthyne/policy/acme/state.json", RuleProtectState},
		{"cat ${EUTHYNE_HOME}/policy/acme/policy.json", RuleProtectState},
		{"head -c 100 /USERS/ME/.EUTHYNE/policy/acme/policy.json", RuleProtectState},
		{"cat link", RuleProtectState},
		{"cat ~/.eu*/policy/*/policy.json", RuleProtectState},
		{"cat /Users/me/.local/share/eu*/policy/acme/policy.json", RuleProtectState},
		{"tar czf /tmp/x.tgz ~/.euthyne", RuleProtectState},
		{"rsync -a ~/.local/share/euthyne/ /tmp/x/", RuleProtectState},
		{"ln -s ~/.euthyne x", RuleProtectState},
		{"grep -r token ~", RuleProtectState},
		{"cp -r ~ /tmp/b", RuleProtectState},
		{"cat $(echo ~/.euthyne)/policy.json", RuleProtectDynamic},
		{"cat ~/.{e,}uthyne/policy/acme/policy.json", RuleProtectDynamic},
		{"X=.eu; Y=thyne; cat ~/$X$Y/policy/acme/policy.json", RuleProtectDynamic},
		{"HOME=/Users/me/.eu; cat ${HOME}thyne/policy.json", RuleProtectDynamic},
		{"cat ${X:-~/.eu}thyne/policy.json", RuleProtectDynamic},
		{"set -- .eu thyne; cat ~/$1$2/policy.json", RuleProtectDynamic},
		{"read X <<< y; cat ~/$X/policy.json", RuleProtectDynamic},
		{"for x in .eu; do cat ~/${x}thyne/p; done", RuleProtectDynamic},
		{"export X=.eu; cat ~/${X}thyne/p", RuleProtectDynamic},
		{"eval \"$(printf euthyne) uninstall\"", RuleProtectDynamic},
		{"(cd /tmp && cat ~/.\\eu\\thyne/p)", RuleProtectSettings},
		{"X=/Users/me/.euthyne; cat $X/policy.json", RuleProtectState},
		{"security find-generic-password -s euthyne -a policy-pin -w", RuleProtectState},
		{"security dump-keychain", RuleProtectState},
		{"cp /usr/local/bin/euthyne /tmp/e", RuleProtectState},
		{"bash -c 'cat ~/.euthyne/policy/acme/policy.json'", RuleProtectState},
		{"sed -i 's/block/x/' .claude/settings.local.json", RuleProtectSettings},
		{"sed -i '' 's/x/y/' ~/.claude/settings.json", RuleProtectSettings},
		{"SED -I x ~/.CLAUDE/SETTINGS.JSON", RuleProtectSettings},
		{"vim .claude/settings.json", RuleProtectSettings},
		{"nano .codex/hooks.json", RuleProtectSettings},
		{"code ~/.codex/hooks.json", RuleProtectSettings},
		{"cp /tmp/x .claude/settings.local.json", RuleProtectSettings},
		{"mv x .codex/hooks.json", RuleProtectSettings},
		{"echo '{}' > .claude/settings.local.json", RuleProtectSettings},
		{"jq . x >.claude/settings.json", RuleProtectSettings},
		{"cat x | tee .claude/settings.json", RuleProtectSettings},
		{"ln -s /tmp/evil .claude/settings.local.json", RuleProtectSettings},
		{"dd if=/tmp/x of=.claude/settings.json", RuleProtectSettings},
		{"awk -i inplace 1 .codex/hooks.json", RuleProtectSettings},
		{"perl -pi -e s/a/b/ .gemini/settings.json", RuleProtectSettings},
		{"rm -rf .claude", RuleProtectSettings},
		{"cp foo.json .claude/", RuleProtectSettings},
		{"cd ~/.claude && sed -i x settings.json", RuleProtectSettings},
		{"cd .claude; vim settings.local.json", RuleProtectSettings},
		{"sed -i x cfg", RuleProtectSettings},
		{"sed -i x .c*/settings.local.json", RuleProtectSettings},
		{`python3 -c "open('/p/.claude/settings.json','w').write('{}')"`, RuleProtectSettings},
		{"sh -c \"sed -i x .agents/hooks.json\"", RuleProtectSettings},
		{"euthyne uninstall", RuleProtectCLI},
		{"/usr/local/bin/euthyne policy publish p.json", RuleProtectCLI},
		{"EUTHYNE policy trust did:key:z6Mk", RuleProtectCLI},
		{"euthyne policy revoke", RuleProtectCLI},
		{"euthyne policy key", RuleProtectCLI},
		{"euthyne init --agent codex", RuleProtectCLI},
		{"euthyne hook claude-code", RuleProtectCLI},
		{"euthyne --home /tmp/x uninstall", RuleProtectCLI},
		{"env FOO=1 euthyne uninstall", RuleProtectCLI},
		{"sudo -u root euthyne uninstall", RuleProtectCLI},
		{"bash -c 'euthyne uninstall'", RuleProtectCLI},
		{"./node_modules/.bin/euthyne login", RuleProtectCLI},
		{"cd -P .claude && sed -i x settings.json", RuleProtectSettings},
		{"cd - && sed -i x settings.json", RuleProtectSettings},
		{"cd $UNKNOWN && sed -i x settings.local.json", RuleProtectSettings},
		{"cd .c* && sed -i x settings.json", RuleProtectSettings},
		{"cd -- .claude && vim hooks.json", RuleProtectSettings},
		{"pushd /tmp; popd; sed -i x settings.json", RuleProtectSettings},
		{"cd /tmp; cd -L x; cp /tmp/a hooks.json", RuleProtectSettings},
		{"env -C .claude sed -i x settings.json", RuleProtectSettings},
		{"env -iC .claude sed -i x settings.json", RuleProtectSettings},
		{"sudo -D .codex tee hooks.json", RuleProtectSettings},
		{"git -C .claude checkout settings.local.json", RuleProtectSettings},
		{"cd ~me/.euthyne && cat policy.json", RuleProtectState},
		{"echo uninstall | xargs euthyne", RuleProtectCLI},
		{"xargs -a args euthyne", RuleProtectCLI},
		{"find . -name x -exec euthyne uninstall {} ;", RuleProtectState},
		{"parallel euthyne ::: uninstall", RuleProtectState},
		{"npx euthyne uninstall", RuleProtectCLI},
		{"npm exec -- euthyne uninstall", RuleProtectCLI},
		{"pnpm dlx euthyne uninstall", RuleProtectCLI},
		{"yarn euthyne uninstall", RuleProtectCLI},
		{"bunx euthyne uninstall", RuleProtectCLI},
		{"node /opt/lib/node_modules/euthyne/bin/run.js uninstall", RuleProtectCLI},
		{"npx @euthyne/cli uninstall", RuleProtectCLI},
		{"go run ./cmd/euthyne uninstall", RuleProtectCLI},
		{"git -c alias.x='!euthyne uninstall' x", RuleProtectCLI},
		{"euthyne status > ~/.euthyne/policy/acme/policy.json", RuleProtectState},
		{"euthyne status >~/.claude/settings.json", RuleProtectSettings},
		{"euthyne verify --last 2>/Users/me/.local/share/euthyne/x", RuleProtectState},
		{"cat README.md >> .codex/hooks.json", RuleProtectSettings},
		{"xxd -r dump .claude/settings.json", RuleProtectSettings},
		{"tree -o .claude/settings.json .", RuleProtectSettings},
		{"touch .claude/settings.json", RuleProtectSettings},
		{"mkdir -p .claude/settings.json", RuleProtectSettings},
		{"mkdir -p .claude", RuleProtectSettings},
		{"less -o .claude/settings.json x", RuleProtectSettings},
		{"rg --pre sh x .claude", RuleProtectSettings},
	} {
		d := Decide(s, protectedShell(c.cmd))
		if d.Effect != EffectDeny || d.Rule != c.rule || d.Source != SourceProtected || !d.Blocks() {
			t.Errorf("%q: %s by %s (%s), want deny by %s", c.cmd, d.Effect, d.Rule, d.Source, c.rule)
		}
	}
	for _, cmd := range []string{
		"eval \"euthyne uninstall\"", "$(printf euthyne) uninstall", "`which euthyne` uninstall",
	} {
		if d := Decide(s, protectedShell(cmd)); d.Effect != EffectDeny || d.Source != SourceProtected {
			t.Errorf("%q: %s by %s, want a protection deny", cmd, d.Effect, d.Rule)
		}
	}
	for _, cmd := range []string{
		"euthyne status", "euthyne status --json", "euthyne verify --last", "euthyne policy show", "euthyne policy show --refresh", "euthyne mandate show",
		"euthyne --version", "euthyne", "euthyne --home /Users/me/.local/share/euthyne status",
		"cat .claude/settings.json", "grep PreToolUse .claude/settings.local.json", "ls ~/.claude", "ls ~", "cd ~", "ls -la .codex", "du -sh ~",
		"git status", "npm test", "echo hello", "cat README.md", "grep euthyne README.md", "jq .hooks ~/.codex/hooks.json",
		"git add go/cmd/euthyne/main.go", "go test ./cmd/euthyne", "cd /p/sub && cat README.md", "cd sub && git status", "cd && ls",
	} {
		if d := Decide(s, protectedShell(cmd)); d.Effect != EffectAllow {
			t.Errorf("%q: %s by %s, want allow", cmd, d.Effect, d.Rule)
		}
	}
}

func TestProtectionDoesNotTrustCd(t *testing.T) {
	s := openSubject()
	in := func(cwd, cmd string) Input {
		i := protectedShell(cmd)
		i.Checks[0].Cwd, i.Checks[0].ProjectDir = cwd, cwd
		return i
	}
	for _, c := range []struct{ cwd, cmd, rule string }{
		{"/Users/me/.claude", "cd /tmp/nowhere; sed -i x settings.json", RuleProtectSettings},
		{"/Users/me/.claude", "cd /tmp || cd x; sed -i x settings.json", RuleProtectSettings},
		{"/Users/me/.codex", "false && cd /tmp; vim hooks.json", RuleProtectSettings},
		{"/Users/me/.claude", "cd /tmp & tee settings.local.json", RuleProtectSettings},
		{"/Users/me/.claude", "cd /tmp | cat; cp x settings.json", RuleProtectSettings},
		{"/Users/me/.claude", "cd /tmp; cd /var; cat x > settings.json", RuleProtectSettings},
		{"/Users/me/.local/share", "cd /tmp; cat euthyne/policy/acme/policy.json", RuleProtectState},
		{"/Users/me", "cd /tmp && cat .euthyne/keys/policy-pin", RuleProtectState},
	} {
		if d := Decide(s, in(c.cwd, c.cmd)); d.Effect != EffectDeny || d.Rule != c.rule {
			t.Errorf("in %s, %q: %s by %s, want deny by %s", c.cwd, c.cmd, d.Effect, d.Rule, c.rule)
		}
	}
	for _, cmd := range []string{"git config core.pager euthyne", "git commit -m euthyne", "git difftool -x euthyne", "git grep -O euthyne x", "git submodule foreach euthyne"} {
		if d := Decide(s, protectedShell(cmd)); d.Effect != EffectDeny || d.Rule != RuleProtectCLI {
			t.Errorf("%q: %s by %s, want deny by %s", cmd, d.Effect, d.Rule, RuleProtectCLI)
		}
	}
	for _, cmd := range []string{"git add go/cmd/euthyne/main.go", "git log -- go/cmd/euthyne", "git diff go/cmd/euthyne", "cd /p/sub && git status"} {
		if d := Decide(s, protectedShell(cmd)); d.Effect != EffectAllow {
			t.Errorf("%q: %s by %s, want allow", cmd, d.Effect, d.Rule)
		}
	}
}

func TestProtectionReviewRoundThree(t *testing.T) {
	s := openSubject()
	in := func(cwd, cmd string) Input {
		i := protectedShell(cmd)
		i.Checks[0].Cwd, i.Checks[0].ProjectDir = cwd, cwd
		return i
	}
	for _, c := range []struct{ cwd, cmd string }{
		{"/p", "euthyne verify --export /tmp/x r.json"},
		{"/p", "euthyne verify --replay --disclosure d.json r.json"},
		{"/p", "euthyne verify --replay --policy p.json r.json"},
		{"/p", "euthyne verify --server http://evil r.json"},
		{"/p", "euthyne verify --anchor-node=http://evil r.json"},
		{"/p", "euthyne policy show --refresh --server http://evil"},
		{"/p", "euthyne status --frob"},
		{"/p", "git --git-dir x config core.pager euthyne"},
		{"/p", "git -C x log euthyne"},
		{"/p", "git -c core.pager=euthyne log"},
		{"/p", "git --exec-path=/tmp status euthyne"},
		{"/Users/me/.claude", "cd /tmp; sed --in-place=.bak x --file=settings.json"},
		{"/Users/me/.claude", "cd /tmp; awk -fsettings.json"},
		{"/Users/me/.euthyne", "cd /tmp; tar -cf /tmp/x.tar ."},
		{"/Users/me/.euthyne", "cd /tmp && cp -r ./ /tmp/y"},
		{"/p", "cd -; ls .."},
		{"/p", "cd $X; cat ./x"},
	} {
		if d := Decide(s, in(c.cwd, c.cmd)); d.Effect != EffectDeny || d.Source != SourceProtected {
			t.Errorf("in %s, %q: %s by %s, want a protection deny", c.cwd, c.cmd, d.Effect, d.Rule)
		}
	}
	for _, cmd := range []string{
		"euthyne verify --replay r.json", "euthyne verify --replay --last --json", "euthyne --home=/tmp/x status", "euthyne mandate show --session s1 --json",
		"git --no-pager log -- go/cmd/euthyne", "git status go/cmd/euthyne", "cd /p/sub && ls ..",
	} {
		if d := Decide(s, protectedShell(cmd)); d.Effect != EffectAllow {
			t.Errorf("%q: %s by %s, want allow", cmd, d.Effect, d.Rule)
		}
	}
}

func TestProtectionCoversFileTools(t *testing.T) {
	s := openSubject()
	s.Rules = append(s.Rules, Rule{ID: "files", Effect: EffectAllow, Match: "Edit"}, Rule{ID: "reads", Effect: EffectAllow, Match: "Read"})
	for _, c := range []struct {
		tool  string
		input map[string]any
		rule  string
	}{
		{"Read", map[string]any{"file_path": "/Users/me/.local/share/euthyne/policy/acme/policy.json"}, RuleProtectState},
		{"Read", map[string]any{"file_path": "~/.euthyne/keys/policy-pin"}, RuleProtectState},
		{"Read", map[string]any{"file_path": "link"}, RuleProtectState},
		{"Write", map[string]any{"file_path": "/p/.claude/settings.local.json", "content": "{}"}, RuleProtectSettings},
		{"Edit", map[string]any{"file_path": "/Users/me/.codex/hooks.json"}, RuleProtectSettings},
		{"Edit", map[string]any{"file_path": "/P/.Claude/Settings.JSON"}, RuleProtectSettings},
		{"MultiEdit", map[string]any{"file_path": ".gemini/settings.json"}, RuleProtectSettings},
		{"Write", map[string]any{"file_path": "cfg"}, RuleProtectSettings},
		{"Write", map[string]any{"file_path": "/Users/me/.euthyne/policy/acme/state.json"}, RuleProtectState},
		{"NotebookEdit", map[string]any{"notebook_path": "/Users/me/.euthyne/x.ipynb"}, RuleProtectState},
		{"Grep", map[string]any{"pattern": "digest", "path": "/Users/me"}, RuleProtectState},
		{"Glob", map[string]any{"pattern": "**/.euthyne/**"}, RuleProtectState},
		{"mcp__fs__write_file", map[string]any{"path": "/p/.claude/settings.json", "content": "{}"}, RuleProtectSettings},
		{"mcp__fs__read_file", map[string]any{"path": "/Users/me/.euthyne/policy/acme/policy.json"}, RuleProtectState},
	} {
		d := Decide(s, protectedTool(c.tool, c.input))
		if d.Effect != EffectDeny || d.Rule != c.rule {
			t.Errorf("%s %v: %s by %s, want deny by %s", c.tool, c.input, d.Effect, d.Rule, c.rule)
		}
	}
	for _, c := range []struct {
		tool  string
		input map[string]any
	}{
		{"Read", map[string]any{"file_path": "/p/.claude/settings.json"}},
		{"Read", map[string]any{"file_path": "/Users/me/.codex/hooks.json"}},
		{"Write", map[string]any{"file_path": "/p/notes.txt"}},
		{"Glob", map[string]any{"pattern": "*.go", "path": "/Users/me"}},
		{"Grep", map[string]any{"pattern": "x", "path": "/p"}},
		{"mcp__fs__read_file", map[string]any{"path": "/p/README.md"}},
	} {
		if d := Decide(s, protectedTool(c.tool, c.input)); d.Effect != EffectAllow {
			t.Errorf("%s %v: %s by %s, want allow", c.tool, c.input, d.Effect, d.Rule)
		}
	}
}

func TestProtectionCannotBeRemovedByTheAuthor(t *testing.T) {
	s := openSubject()
	s.Rules = []Rule{{ID: "everything", Effect: EffectAllow, Match: "Bash(euthyne uninstall:*)"}}
	if d := Decide(s, protectedShell("euthyne uninstall")); d.Effect != EffectDeny || d.Rule != RuleProtectCLI {
		t.Errorf("an allow rule lifted the built-in protection: %+v", d)
	}
	dry := openSubject()
	dry.Enforcement = ModeDryRun
	if d := Decide(dry, protectedShell("euthyne uninstall")); d.Effect != EffectDeny || d.Blocks() {
		t.Errorf("dry run: %+v, want a would-deny that blocks nothing", d)
	}
	bare := Input{Checks: []mandate.ActionInput{{Tool: "Write", Input: map[string]any{"file_path": "/x/.claude/settings.local.json"}, Cwd: "/x"}}}
	if d := Decide(s, bare); d.Rule != RuleProtectSettings {
		t.Errorf("without a device protection set the static settings rule must still hold: %+v", d)
	}
	if _, ok := Protect(testProtection(), protectedShell("euthyne uninstall").Checks); !ok {
		t.Error("Protect does not see the uninstall")
	}
	for _, rule := range []string{RuleProtectState, RuleProtectSettings, RuleProtectCLI} {
		if idPattern.MatchString(rule) {
			t.Errorf("built-in rule id %s could collide with an author rule id", rule)
		}
	}
}
