package capture

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

func TestHomeRelativePathsReachHomeDenies(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	repo := filepath.Join(home, "repo")
	for _, d := range []string{repo, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	hermes := func(tool string, input map[string]any) []mandate.ActionInput {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"hook_event_name": "pre_tool_call", "session_id": "s1", "cwd": repo, "tool_name": tool, "tool_input": input})
		if err != nil {
			t.Fatal(err)
		}
		ev, err := hermesAdapter{}.decode(Config{Event: "pre_tool_call"}, raw)
		if err != nil {
			t.Fatal(err)
		}
		return ev.policy
	}
	if got := hermes("read_file", map[string]any{"path": "~" + u.Username + "/.ssh/id_rsa"}); got[0].Input["file_path"] != filepath.Join(u.HomeDir, ".ssh", "id_rsa") {
		t.Errorf("~%s/.ssh/id_rsa resolved to %v, want it under %s", u.Username, got[0].Input["file_path"], u.HomeDir)
	}
	sub := policy.Subject{Enforcement: policy.ModeEnforce, OnUndecidable: policy.EffectDeny, DefaultEffect: policy.EffectAllow, Rules: []policy.Rule{
		{ID: "no-ssh", Effect: policy.EffectDeny, Match: "Read(~/.ssh/**)", Reason: "x"},
	}}
	for name, c := range map[string]struct {
		checks []mandate.ActionInput
		rule   string
	}{
		"hermes search_files ~/.ssh":           {hermes("search_files", map[string]any{"pattern": ".", "path": "~/.ssh"}), "no-ssh"},
		"hermes read_file for an unknown user": {hermes("read_file", map[string]any{"path": "~no-such-user-euthyne/.ssh/id_rsa"}), policy.RuleUndecidable},
		"a tilde path from any other harness":  {[]mandate.ActionInput{{Tool: "Read", Input: map[string]any{"file_path": "~/.ssh/id_rsa"}}}, policy.RuleUndecidable},
		"glob with an absolute pattern":        {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": filepath.Join(home, ".ssh", "*")}}}, "no-ssh"},
		"glob climbing out of the repository":  {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "../.ssh/*"}}}, "no-ssh"},
		"glob climbing after a wildcard":       {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "*/../../.ssh/*"}}}, policy.RuleUndecidable},
		"glob with a tilde pattern":            {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "~/.ssh/*"}}}, policy.RuleUndecidable},
		"glob hiding dot dot in braces":        {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "{../../..,x}/.ssh/*"}}}, "no-ssh"},
		"glob hiding an absolute root":         {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "{" + filepath.Join(home, ".ssh") + ",x}/*"}}}, "no-ssh"},
		"glob with dot dot inside a segment":   {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "x/a..b/*"}}}, policy.RuleUndecidable},
		"glob with an unclosed brace":          {[]mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "{../..,x/.ssh/*"}}}, policy.RuleUndecidable},
		"grep with an unrecognized path key":   {[]mandate.ActionInput{{Tool: "Grep", Input: map[string]any{"pattern": "x", "dir": filepath.Join(home, ".ssh")}}}, policy.RuleUndecidable},
		"grok grep":                            {[]mandate.ActionInput{grokPolicyCheck("grep", map[string]any{"pattern": "x", "search_path": filepath.Join(home, ".ssh")})}, policy.RuleProtectUnmapped},
		"grok hashline_grep":                   {[]mandate.ActionInput{grokPolicyCheck("hashline_grep", map[string]any{"pattern": "x"})}, policy.RuleProtectUnmapped},
	} {
		for i := range c.checks {
			if c.checks[i].Cwd == "" {
				c.checks[i].Cwd = repo
			}
			c.checks[i].ProjectDir, c.checks[i].Home = repo, home
		}
		d := policy.Decide(sub, policyInput(Config{}, event{}, c.checks, ""))
		if d.Effect != policy.EffectDeny || !d.Blocks() || c.rule != "" && d.Rule != c.rule {
			t.Errorf("%s: %s by %s, want deny by %q", name, d.Effect, d.Rule, c.rule)
		}
	}
	braces := []mandate.ActionInput{{Tool: "Glob", Input: map[string]any{"pattern": "**/*.{ts,tsx}"}, Cwd: repo, ProjectDir: repo, Home: home}}
	if d := policy.Decide(sub, policyInput(Config{}, event{}, braces, "")); d.Effect != policy.EffectAllow {
		t.Errorf("a plain brace glob inside the repository: %s by %s, want allowed", d.Effect, d.Rule)
	}
}
