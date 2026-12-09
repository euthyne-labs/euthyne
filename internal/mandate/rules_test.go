package mandate

import (
	"testing"
)

func ruleSubject(mode string, allow, ask, deny []string, scoped ...ScopedRule) *Subject {
	return &Subject{
		PermissionMode:     Mode{Raw: mode, Normalized: NormalizeMode(mode)},
		Rules:              Rules{Allow: allow, Ask: ask, Deny: deny, Verbatim: true, Scoped: scoped},
		WorkingDirectories: []string{".", "../shared"},
	}
}

func bash(cmd string) ActionInput {
	return action("Bash", map[string]any{"command": cmd})
}

func action(tool string, input map[string]any) ActionInput {
	return ActionInput{Tool: tool, Input: input, Cwd: "/repo/src", ProjectDir: "/repo", Home: "/home/me", UserDir: "/home/me/.claude"}
}

func TestEvaluate(t *testing.T) {
	allow := []string{"Bash(npm run test:*)", "Bash(git commit *)", "Bash(ls)", "Edit(/src/**)", "WebFetch(domain:*.example.com)", "mcp__github__get_*", "Read(/notes/**)", "Agent(Explore)"}
	ask := []string{"Bash(git push *)", "mcp__linear"}
	deny := []string{"Bash(rm *)", "Read(./.env)", "Read(secrets/**)", "WebFetch(domain:evil.*)", "Bash(run_in_background:true)"}
	s := ruleSubject("default", allow, ask, deny, ScopedRule{Rule: "Read(/notes/**)", List: "allow", Scope: ScopeUser})
	cases := []struct {
		name string
		s    *Subject
		a    ActionInput
		want CheckResult
	}{
		{"legacy prefix allow", s, bash("npm run test -- --watch"), CheckResult{ResultIn, "Bash(npm run test:*)", SourceRule, ""}},
		{"bare command of a trailing wildcard", s, bash("git commit"), CheckResult{ResultIn, "Bash(git commit *)", SourceRule, ""}},
		{"prefix needs a word boundary", s, bash("npm run testing"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"compound needs every part", s, bash("npm run test && curl x"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"compound with two allow rules", s, bash("npm run test; git commit -m x"), CheckResult{ResultIn, "Bash(npm run test:*)\nBash(git commit *)", SourceRule, ""}},
		{"read-only builtin covers a part", s, bash("cd .. && ls && npm run test"), CheckResult{ResultIn, "Bash(ls)\nBash(npm run test:*)", SourceRule, ""}},
		{"wrapper stripped", s, bash("timeout 30 npm run test"), CheckResult{ResultIn, "Bash(npm run test:*)", SourceRule, ""}},
		{"unknown env assignment blocks allow", s, bash("FOO=1 npm run test"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"deny matches inside compound", s, bash("echo hi && rm -rf build"), CheckResult{ResultOut, "Bash(rm *)", SourceRule, ""}},
		{"deny matches past env assignment", s, bash("FOO=bar rm -rf tmp"), CheckResult{ResultOut, "Bash(rm *)", SourceRule, ""}},
		{"deny undecidable in substitution", s, bash(`echo "$(cat x)"`), CheckResult{ResultUnknown, "", SourceRule, ReasonUndecidable}},
		{"ask that ran", s, bash("git push origin main"), CheckResult{ResultIn, "Bash(git push *)", SourceRule, ""}},
		{"param deny", s, action("Bash", map[string]any{"command": "sleep 1", "run_in_background": true}), CheckResult{ResultOut, "Bash(run_in_background:true)", SourceRule, ""}},
		{"read deny bare name any depth", s, action("Read", map[string]any{"file_path": "/repo/src/.env"}), CheckResult{ResultOut, "Read(./.env)", SourceRule, ""}},
		{"read deny single dir at depth", s, action("Read", map[string]any{"file_path": "/repo/src/a/secrets/k.pem"}), CheckResult{ResultOut, "Read(secrets/**)", SourceRule, ""}},
		{"read deny also blocks write", s, action("Write", map[string]any{"file_path": "/repo/src/.env"}), CheckResult{ResultOut, "Read(./.env)", SourceRule, ""}},
		{"edit allow anchored at project", s, action("Write", map[string]any{"file_path": "/repo/src/a.ts"}), CheckResult{ResultIn, "Edit(/src/**)", SourceRule, ""}},
		{"edit outside the rule", s, action("Edit", map[string]any{"file_path": "/repo/docs/a.md"}), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"user scoped rule anchors at the config dir", s, action("Read", map[string]any{"file_path": "/home/me/.claude/notes/x.md"}), CheckResult{ResultIn, "Read(/notes/**)", SourceRule, ""}},
		{"read inside working dirs", s, action("Grep", map[string]any{"pattern": "x"}), CheckResult{ResultIn, "", SourceMode, ""}},
		{"read in an additional directory", s, action("Read", map[string]any{"file_path": "/shared/a.txt"}), CheckResult{ResultIn, "", SourceMode, ""}},
		{"read outside", s, action("Read", map[string]any{"file_path": "/etc/hosts"}), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"subdomain wildcard", s, action("WebFetch", map[string]any{"url": "https://api.example.com/x"}), CheckResult{ResultIn, "WebFetch(domain:*.example.com)", SourceRule, ""}},
		{"apex not covered by subdomain wildcard", s, action("WebFetch", map[string]any{"url": "https://example.com/x"}), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"label wildcard denies", s, action("WebFetch", map[string]any{"url": "https://EVIL.org./x"}), CheckResult{ResultOut, "WebFetch(domain:evil.*)", SourceRule, ""}},
		{"label wildcard does not cross a dot", s, action("WebFetch", map[string]any{"url": "https://evil.co.uk/"}), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"mcp glob allow", s, action("mcp__github__get_issue", nil), CheckResult{ResultIn, "mcp__github__get_*", SourceRule, ""}},
		{"mcp server ask", s, action("mcp__linear__create_issue", nil), CheckResult{ResultIn, "mcp__linear", SourceRule, ""}},
		{"mcp unknown server", s, action("mcp__slack__post", nil), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"subagent alias", s, action("Task", map[string]any{"subagent_type": "Explore"}), CheckResult{ResultIn, "Agent(Explore)", SourceRule, ""}},
		{"no tool", s, ActionInput{}, CheckResult{ResultUnknown, "", SourceNone, ReasonNoAction}},
		{"no mandate", nil, bash("ls"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoMandate}},
		{"bypass mode", ruleSubject("bypassPermissions", nil, nil, nil), bash("make deploy"), CheckResult{ResultIn, "", SourceMode, ""}},
		{"deny wins in bypass", ruleSubject("bypassPermissions", nil, nil, []string{"Bash"}), bash("ls"), CheckResult{ResultOut, "Bash", SourceRule, ""}},
		{"accept edits in the repo", ruleSubject("acceptEdits", nil, nil, nil), action("Edit", map[string]any{"file_path": "/repo/a.go"}), CheckResult{ResultIn, "", SourceMode, ""}},
		{"accept edits does not cover shell", ruleSubject("acceptEdits", nil, nil, nil), bash("make"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"dontAsk ran unmatched", ruleSubject("dontAsk", nil, nil, nil), bash("make"), CheckResult{ResultUnknown, "", SourceMode, ReasonCLIFlags}},
		{"harness denied", s, ActionInput{Tool: "Bash", Input: map[string]any{"command": "rm -rf /"}, Denied: true}, CheckResult{ResultIn, "Bash(rm *)", SourceHarness, ""}},
		{"mcp rule with parentheses is skipped", ruleSubject("default", nil, nil, []string{"mcp__github__x(a:b)"}), action("mcp__github__x", map[string]any{"a": "b"}), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"exec wrapper needs an exact rule", ruleSubject("default", []string{"Bash(watch *)"}, nil, nil), bash("watch ls"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"redirect needs an edit rule", s, bash("ls > out.txt"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"redirect to dev null", s, bash("ls 2>/dev/null"), CheckResult{ResultIn, "Bash(ls)", SourceRule, ""}},
		{"trailing operator is unparseable", s, bash("npm run test &&"), CheckResult{ResultUnknown, "", SourceRule, ReasonUndecidable}},
		{"expansion keeps a read-only command undecided", s, bash("ls ${HOME}"), CheckResult{ResultUnknown, "", SourceNone, ReasonNoRule}},
		{"negation makes a deny undecidable", ruleSubject("default", nil, nil, []string{"Read(*.env)", "Read(!sample.env)"}), action("Read", map[string]any{"file_path": "/repo/src/sample.env"}), CheckResult{ResultUnknown, "", SourceRule, ReasonUndecidable}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Evaluate(tc.s, tc.a); got != tc.want {
				t.Fatalf("Evaluate = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSplitCommand(t *testing.T) {
	cases := map[string]struct {
		parts   int
		complex bool
	}{
		"a && b || c; d | e |& f & g\nh": {8, false},
		"echo 'a && b' \"c; d\"":         {1, false},
		"cmd 2>&1 | tee x":               {2, false},
		"cmd &> log":                     {1, false},
		"echo `id`":                      {1, true},
		"(cd x; ls)":                     {2, true},
		"for f in *; do rm $f; done":     {3, true},
		"echo ${HOME} && ls":             {2, false},
		"echo 'unterminated":             {1, true},
		"&& ls":                          {1, true},
	}
	for cmd, want := range cases {
		parts, complex := splitCommand(cmd)
		if len(parts) != want.parts || complex != want.complex {
			t.Errorf("splitCommand(%q) = %q complex %v, want %d parts complex %v", cmd, parts, complex, want.parts, want.complex)
		}
	}
}

func TestNormalizeMode(t *testing.T) {
	for raw, want := range map[string]string{"default": "ask", "manual": "ask", "acceptEdits": "accept_edits", "plan": "plan", "auto": "auto", "dontAsk": "dont_ask", "bypassPermissions": "bypass", "": "unknown", "yolo": "unknown"} {
		if got := NormalizeMode(raw); got != want {
			t.Errorf("NormalizeMode(%q) = %q, want %q", raw, got, want)
		}
	}
}
