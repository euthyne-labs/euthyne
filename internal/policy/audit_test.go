package policy

import (
	"crypto/ed25519"
	"runtime"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

func auditSubject() Subject {
	return Subject{Enforcement: ModeEnforce, OnUndecidable: EffectDeny, DefaultEffect: EffectAllow, Rules: []Rule{
		{ID: "no-rm", Effect: EffectDeny, Match: "Bash(rm:*)", Reason: "No deletes"},
		{ID: "no-ssh", Effect: EffectDeny, Match: "Read(//Users/me/.ssh/**)", Reason: "Keys stay put"},
		{ID: "no-env", Effect: EffectDeny, Match: "Read(./.env)", Reason: "Secrets stay out"},
		{ID: "no-bypass", Effect: EffectDeny, Match: "Mode(bypassPermissions)", Reason: "Bypass is off limits"},
	}}
}

func shellInput(cmd string) Input {
	return Input{Checks: []mandate.ActionInput{{Tool: "Bash", Input: map[string]any{"command": cmd}, Cwd: "/p", ProjectDir: "/p"}}, Mode: "default"}
}

func TestDenyRulesSeeThroughShellEvasions(t *testing.T) {
	s := auditSubject()
	for _, cmd := range []string{
		"rm a", "env rm a", "env -i FOO=1 rm a", "sudo rm a", "sudo -u root rm a", "/bin/rm a", `"rm" a`, `r\m a`, `\rm a`, "'rm' a",
		"rm\ta", "bash -c 'rm a'", `sh -c "rm a"`, "bash -lc 'ls && rm a'", "zsh -c \"sh -c 'rm a'\"", "nice -n 5 rm a", "xargs -I {} rm {}", "doas rm a",
	} {
		if d := Decide(s, shellInput(cmd)); d.Effect != EffectDeny || d.Rule != "no-rm" {
			t.Errorf("%q: %s by %s, want deny by no-rm", cmd, d.Effect, d.Rule)
		}
	}
	for _, cmd := range []string{"ls", "echo rm", "git rm a", "bash script.sh", "rmdir x"} {
		if d := Decide(s, shellInput(cmd)); d.Effect != EffectAllow {
			t.Errorf("%q: %s by %s, want allow", cmd, d.Effect, d.Rule)
		}
	}
	for _, cmd := range []string{
		"env -S 'rm a'", "env -iS 'rm a'", `env -S"rm a"`, "env --split-string='rm a'", "env --split-string 'rm a'", "env --frobnicate rm a",
		"sudo -iu root rm a", "sudo -s rm a", "sudo --login rm a", "nice --frob rm a", "nohup -x rm a", "timeout --frob 5 rm a", "xargs --frob rm a",
		"bash -o pipefail -c", "echo 'rm a' | sh", "cat x | /bin/bash", "sh -s", "bash --frob -c 'rm a'", "bash -cz 'rm a'",
		"watch rm a", "flock /tmp/l rm a", "su -c 'rm a'", "ssh host rm a", "find . -exec rm {} ;", "$CMD a", "${X}rm a", "/bin/r? a", "busybox --x rm a",
	} {
		if d := Decide(s, shellInput(cmd)); d.Effect != EffectDeny {
			t.Errorf("%q: %s by %s, want deny (rule or undecidable)", cmd, d.Effect, d.Rule)
		}
	}
	for _, cmd := range []string{
		"bash -e -o pipefail -c 'rm a'", "bash -c -- 'rm a'", "bash --norc -lc 'rm a'", "sh -ec 'ls; rm a'", "/bin/sh -c 'rm a'",
		"sudo -E -u root -- rm a", "env -u HOME -- rm a", "timeout -s KILL 5 rm a", "time -p rm a", "busybox rm a", "nice -5 rm a", "stdbuf -oL rm a",
		"command -p rm a", "xargs -0 -n 1 rm", "setsid -f rm a", "doas -u root rm a",
	} {
		if d := Decide(s, shellInput(cmd)); d.Effect != EffectDeny || d.Rule != "no-rm" {
			t.Errorf("%q: %s by %s, want deny by no-rm", cmd, d.Effect, d.Rule)
		}
	}
	for _, cmd := range []string{"bash script.sh", "[ -f x ] && ls", "sudo -E ls", "command -v rm", "env FOO=1 ls"} {
		if d := Decide(s, shellInput(cmd)); d.Effect != EffectAllow {
			t.Errorf("%q: %s by %s, want allow", cmd, d.Effect, d.Rule)
		}
	}
}

func TestShellBypassAttemptsFailClosed(t *testing.T) {
	s := auditSubject()
	for _, c := range []struct{ name, cmd string }{
		{"shell flag group with o before c", "sh -oc posix 'rm a'"},
		{"shell flag group with O before c", "bash -Oc extglob 'rm a'"},
		{"bang prefix", "! rm a"},
		{"leading redirection", ">f rm a"},
		{"leading fd redirection", "2>/dev/null rm a"},
		{"leading input redirection", "<in rm a"},
		{"pkexec", "pkexec rm a"},
		{"chrt", "chrt -f 10 rm a"},
		{"taskset", "taskset -c 0 rm a"},
		{"numactl", "numactl --cpunodebind=0 rm a"},
		{"prlimit", "prlimit --nofile=10 rm a"},
		{"cgexec", "cgexec -g cpu:x rm a"},
		{"unbuffer", "unbuffer rm a"},
		{"fakeroot", "fakeroot rm a"},
		{"absolute shell reading stdin", "echo 'rm a' | /bin/sh"},
		{"shell script on stdin flag", "bash -s < x"},
		{"env grouped split string", "env -iS 'rm a'"},
		{"env attached split string", `env -S"rm a"`},
		{"env long split string", "env --split-string='rm a'"},
		{"env unknown flag", "env --frobnicate rm a"},
		{"sudo grouped login", "sudo -iu root rm a"},
		{"sudo shell", "sudo -s rm a"},
		{"nice unknown flag", "nice --frob rm a"},
		{"nohup flag", "nohup -x rm a"},
		{"timeout unknown flag", "timeout --frob 5 rm a"},
		{"xargs unknown flag", "xargs --frob rm a"},
		{"shell unknown long flag", "bash --frob -c 'rm a'"},
		{"shell unknown short flag", "bash -cz 'rm a'"},
		{"shell -c without script", "bash -o pipefail -c"},
		{"watch", "watch rm a"},
		{"flock", "flock /tmp/l rm a"},
		{"su", "su -c 'rm a'"},
		{"ssh", "ssh host rm a"},
		{"find exec", "find . -exec rm {} ;"},
		{"variable command", "$CMD a"},
		{"braced variable command", "${X}rm a"},
		{"glob command", "/bin/r? a"},
		{"busybox flag", "busybox --x rm a"},
		{"double bracket", "[[ -f x ]] && x"},
		{"eval", "eval rm a"},
		{"exec", "exec rm a"},
		{"nested shells past the depth limit", `sh -c "sh -c \"sh -c 'sh -c x'\""`},
		{"shell arg flag before an unknown letter", "bash -os posix 'rm a'"},
		{"shell O flag before an unknown letter", "bash -Oz extglob 'rm a'"},
	} {
		if d := Decide(s, shellInput(c.cmd)); d.Effect != EffectDeny {
			t.Errorf("%s %q: %s by %s, want deny by the rule or as undecidable", c.name, c.cmd, d.Effect, d.Rule)
		}
	}
}

func TestPathDenyFoldsCaseOnCaseInsensitiveSystems(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("case folding applies where the file system folds case")
	}
	s := auditSubject()
	for _, cmd := range []string{"RM a", "/BIN/RM a", "Env rm a", "ENV RM a", "BASH -c 'rm a'", "/BIN/SH -c 'RM a'", "SUDO rm a", "Watch rm a"} {
		if d := Decide(s, shellInput(cmd)); d.Effect != EffectDeny {
			t.Errorf("%q: %s by %s, want deny on a case-folding file system", cmd, d.Effect, d.Rule)
		}
	}
	for _, p := range []string{"/users/me/.SSH/id_rsa", "/p/.ENV"} {
		in := Input{Checks: []mandate.ActionInput{{Tool: "Read", Input: map[string]any{"file_path": p}, Cwd: "/p", ProjectDir: "/p"}}, Mode: "default"}
		if d := Decide(s, in); d.Effect != EffectDeny {
			t.Errorf("%s: %s by %s, want deny", p, d.Effect, d.Rule)
		}
	}
}

func TestModeRulesAcrossHarnesses(t *testing.T) {
	s := auditSubject()
	for mode, want := range map[string]string{"never": EffectDeny, "bypassPermissions": EffectDeny, "": EffectDeny, "turbo": EffectDeny, "default": EffectAllow, "on-request": EffectAllow} {
		in := shellInput("ls")
		in.Mode = mode
		if d := Decide(s, in); d.Effect != want {
			t.Errorf("mode %q: %s by %s, want %s", mode, d.Effect, d.Rule, want)
		}
	}
	plain := Subject{Enforcement: ModeEnforce, OnUndecidable: EffectDeny, DefaultEffect: EffectAllow}
	if d := Decide(plain, Input{Checks: shellInput("ls").Checks}); d.Effect != EffectAllow {
		t.Errorf("a policy without Mode rules needs no mode: %s by %s", d.Effect, d.Rule)
	}
}

func TestUndecidableAllowKeepsADecidedAsk(t *testing.T) {
	s := Subject{Enforcement: ModeEnforce, OnUndecidable: EffectAllow, DefaultEffect: EffectAllow, Rules: []Rule{
		{ID: "edit-ask", Effect: EffectAsk, Match: "Edit(./infra/**)", Reason: "Infra needs a human"},
		{ID: "no-rm", Effect: EffectDeny, Match: "Bash(rm:*)", Reason: "No deletes"},
	}}
	in := Input{Mode: "default", Checks: []mandate.ActionInput{
		{Tool: "Edit", Input: map[string]any{"file_path": "/p/infra/main.tf"}, Cwd: "/p", ProjectDir: "/p"},
		{Tool: "Edit", Input: map[string]any{}, Cwd: "/p", ProjectDir: "/p"},
	}}
	if d := Decide(s, in); d.Effect != EffectAsk || d.Rule != "edit-ask" {
		t.Errorf("an undecidable sibling turned a decided ask into %s by %s", d.Effect, d.Rule)
	}
	if d := Decide(s, shellInput("watch make")); d.Effect != EffectAllow || d.Rule != RuleUndecidable {
		t.Errorf("onUndecidable allow: %s by %s", d.Effect, d.Rule)
	}
}

func TestGrantTargetsIgnoreCase(t *testing.T) {
	s := Subject{Enforcement: ModeEnforce, OnUndecidable: EffectDeny, DefaultEffect: EffectAllow, Grants: []Grant{
		{ID: "contractors", Kind: KindTeam, Members: []string{"github:jdoe"}, DefaultEffect: EffectDeny},
		{ID: "reviewers", Kind: KindSubagent, AgentTypes: []string{"code-reviewer"}, DefaultEffect: EffectDeny},
	}}
	human := shellInput("ls")
	human.Human = "github:JDoe"
	if d := Decide(s, human); d.Effect != EffectDeny {
		t.Errorf("a login's case escaped the team grant: %s by %s", d.Effect, d.Rule)
	}
	agent := shellInput("ls")
	agent.AgentType = "Code-Reviewer"
	if d := Decide(s, agent); d.Effect != EffectDeny {
		t.Errorf("an agent type's case escaped the subagent grant: %s by %s", d.Effect, d.Rule)
	}
}

func TestRulesThatCanNeverMatchAreRefused(t *testing.T) {
	priv := testKey(t)
	for name, match := range map[string]string{
		"mcp pattern":     "mcp__github__merge(repo:x)",
		"lowercase tool":  "bash(rm:*)",
		"unknown mode":    "Mode(Bypass)",
		"misspelled mode": "Mode(bypassPermission)",
	} {
		sub := testSubject()
		sub.Rules[0].Match = match
		did := mandate.DIDKey(priv.Public().(ed25519.PublicKey))
		c := Credential{
			Context: []string{mandate.ContextVC, ContextPolicy}, Type: []string{"VerifiableCredential", CredentialType},
			ID: ID(sub.Policy, sub.Version), Issuer: did, ValidFrom: testNow.Format(time.RFC3339), ValidUntil: testNow.Add(time.Hour).Format(time.RFC3339),
			CredentialStatus:  StatusEntry{ID: testStatusURL + "#1", Type: StatusEntryType, StatusPurpose: PurposeRevoke, StatusListIndex: "1", StatusListCredential: testStatusURL},
			CredentialSubject: sub,
		}
		if _, err := Sign(c, priv, testNow); err == nil {
			t.Errorf("%s: %s was signed", name, match)
		}
	}
}
