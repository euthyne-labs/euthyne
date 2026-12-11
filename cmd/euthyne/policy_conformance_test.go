package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

type policyCase struct {
	Fixture       string      `json:"fixture"`
	Ask           string      `json:"ask"`
	Golden        string      `json:"golden"`
	Shell         toolShape   `json:"shell"`
	Edit          toolShape   `json:"edit"`
	Agent         *agentShape `json:"agent"`
	SessionField  string      `json:"session_field"`
	Post          string      `json:"post"`
	PostUndecided bool        `json:"post_undecided"`
}

type toolShape struct {
	NameField  string `json:"name_field"`
	Name       string `json:"name"`
	InputField string `json:"input_field"`
	Key        string `json:"key"`
	Encoded    bool   `json:"encoded"`
}

type agentShape struct {
	IDField   string `json:"id_field"`
	TypeField string `json:"type_field"`
}

func (c *policyCase) defaults() {
	fill := func(t *toolShape, name, key string) {
		if t.NameField == "" {
			t.NameField = "tool_name"
		}
		if t.InputField == "" {
			t.InputField = "tool_input"
		}
		if t.Name == "" {
			t.Name = name
		}
		if t.Key == "" {
			t.Key = key
		}
	}
	fill(&c.Shell, "Bash", "command")
	fill(&c.Edit, "Write", "file_path")
	if c.SessionField == "" {
		c.SessionField = "session_id"
	}
}

func (c policyCase) payload(t *testing.T, raw string, shape toolShape, value, agentType string) string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	fields[shape.NameField] = shape.Name
	var input any = map[string]any{shape.Key: value}
	if shape.Encoded {
		enc, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		input = string(enc)
	}
	fields[shape.InputField] = input
	if agentType != "" {
		if c.Agent == nil {
			t.Fatal("this agent has no subagent fields")
		}
		fields[c.Agent.IDField], fields[c.Agent.TypeField] = "agent-7", agentType
	}
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

type policyHarness struct {
	t       *testing.T
	s       *sandbox
	priv    ed25519.PrivateKey
	org     string
	version int
	index   int
	prev    *string
	current policy.Signed
}

func newPolicyHarness(t *testing.T, s *sandbox) *policyHarness {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(s.home)
	if err != nil {
		t.Fatal(err)
	}
	return &policyHarness{t: t, s: s, priv: priv, org: cfg.Org}
}

func basePolicy() policy.Subject {
	return policy.Subject{
		Policy: "default", Language: policy.Language, Enforcement: policy.ModeEnforce,
		OnUndecidable: policy.EffectDeny, DefaultEffect: policy.EffectAllow, RefreshSeconds: 900, GraceSeconds: 3600,
		Rules: []policy.Rule{
			{ID: "no-push", Effect: policy.EffectDeny, Match: "Bash(git push:*)", Reason: "Pushes go through CI"},
			{ID: "tf-apply", Effect: policy.EffectAsk, Match: "Bash(terraform apply:*)", Reason: "Infrastructure changes need a human"},
			{ID: "tests", Effect: policy.EffectAllow, Match: "Bash(npm test:*)"},
		},
	}
}

func (h *policyHarness) sign(sub policy.Subject) (policy.Signed, error) {
	h.version++
	h.index++
	did := mandate.DIDKey(h.priv.Public().(ed25519.PublicKey))
	sub.ID, sub.Version, sub.Previous = policy.OrgPrefix+h.org, h.version, h.prev
	idx := strconv.Itoa(h.index)
	url := "https://api.euthyne.test/v1/orgs/" + h.org + "/policy-status"
	now := time.Now().UTC().Truncate(time.Second).Add(time.Duration(h.version) * time.Second)
	return policy.Sign(policy.Credential{
		Context: []string{mandate.ContextVC, policy.ContextPolicy}, Type: []string{"VerifiableCredential", policy.CredentialType},
		ID: policy.ID(sub.Policy, sub.Version), Issuer: did,
		ValidFrom: now.Add(-time.Minute).Format(time.RFC3339), ValidUntil: now.AddDate(0, 0, 30).Format(time.RFC3339),
		CredentialStatus:  policy.StatusEntry{ID: url + "#" + idx, Type: policy.StatusEntryType, StatusPurpose: policy.PurposeRevoke, StatusListIndex: idx, StatusListCredential: url},
		CredentialSubject: sub,
	}, h.priv, now)
}

func (h *policyHarness) install(sub policy.Subject, revoke bool, refreshedAgo time.Duration) {
	h.t.Helper()
	signed, err := h.sign(sub)
	if err != nil {
		h.t.Fatal(err)
	}
	var revoked []int
	for i := 1; i < h.index; i++ {
		revoked = append(revoked, i)
	}
	if revoke {
		revoked = append(revoked, h.index)
	}
	did := mandate.DIDKey(h.priv.Public().(ed25519.PublicKey))
	now := time.Now().UTC()
	list, err := policy.NewStatusList(signed.Credential.CredentialStatus.StatusListCredential, did, revoked, now.Add(time.Duration(h.version)*time.Second))
	if err != nil {
		h.t.Fatal(err)
	}
	status, err := policy.SignStatus(list, h.priv, now)
	if err != nil {
		h.t.Fatal(err)
	}
	cache, err := policy.NewCache(h.s.home, h.org)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := cache.Store(h.org, signed, status, now.Add(-refreshedAgo)); err != nil {
		h.t.Fatal(err)
	}
	ks := keys.FileStore{Dir: filepath.Join(h.s.home, "keys")}
	pin, _, err := policy.LoadPin(ks, h.org)
	if err != nil {
		h.t.Fatal(err)
	}
	next, err := pin.Next(signed, status)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := policy.SavePin(ks, next); err != nil {
		h.t.Fatal(err)
	}
	h.prev, h.current = &signed.Digest, signed
}

func preToolPayload(t *testing.T, raw, command, agentType string) string {
	t.Helper()
	c := policyCase{Agent: &agentShape{IDField: "agent_id", TypeField: "agent_type"}}
	c.defaults()
	return c.payload(t, raw, c.Shell, command, agentType)
}

func settingsFile(t *testing.T, a agentSpec, s *sandbox) string {
	t.Helper()
	if !a.userOnly() {
		return a.repoSettings(s.repo)
	}
	f, err := a.userFile()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func conformPolicy(t *testing.T, a agentSpec, m manifest) {
	if m.Policy == nil {
		t.Skipf("%s has no pre-tool blocking yet: its hook records and never decides", a.harness)
	}
	pc := *m.Policy
	pc.defaults()
	s := newSandbox(t, a)
	s.init(s.scope(), a.harness)
	raw := s.render(m.fixture(t, pc.Fixture))
	h := newPolicyHarness(t, s)
	event := m.preArg()
	shell := func(command, agentType string) string { return pc.payload(t, raw, pc.Shell, command, agentType) }

	run := func(label, command, agentType string) (string, string, receipt.Action) {
		t.Helper()
		before := s.pending()
		r := s.hook(a.harness, event, shell(command, agentType))
		if r.code != 0 || r.stderr != "" || r.leaked != "" {
			t.Fatalf("%s: exit %d stderr %q leaked %q", label, r.code, r.stderr, r.leaked)
		}
		decision, err := decisionOf(a.harness, r.stdout)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if decision == "" && r.stdout != "" {
			t.Fatalf("%s: printed %q without denying: a hook may only narrow what the harness allows, never answer allow", label, r.stdout)
		}
		recs := s.receipts()
		if len(recs) != before+1 {
			t.Fatalf("%s: %d receipts signed, want the decision's receipt", label, len(recs)-before)
		}
		return decision, r.stdout, recs[len(recs)-1].Statement.Predicate
	}
	expect := func(label string, p receipt.Action, effect, mode, rule string) {
		t.Helper()
		d, ref := p.Decision, p.Policy
		if d == nil || ref == nil {
			t.Fatalf("%s: receipt lacks the decision or the policy: %+v", label, p)
		}
		if d.Effect != effect || d.Mode != mode || d.Rule != rule || d.Tier != receipt.TierRule || d.Evaluator != policy.Evaluator {
			t.Errorf("%s: receipt decision %+v, want %s %s by %s", label, *d, effect, mode, rule)
		}
		if ref.Issuer != h.current.Credential.Issuer {
			t.Errorf("%s: receipt policy names issuer %q, want %s", label, ref.Issuer, h.current.Credential.Issuer)
		}
		if ref.Digest != h.current.Digest || ref.ID != h.current.Credential.ID || ref.Version != h.version || ref.StatusListIndex != strconv.Itoa(h.index) || ref.StatusCheckedAt == "" {
			t.Errorf("%s: receipt policy %+v is not the cached %s", label, *ref, h.current.Credential.ID)
		}
	}
	replay := func(label string, p receipt.Action, command, agentType string) {
		t.Helper()
		again, err := policy.Parse(h.current.Raw)
		if err != nil || again.Digest != p.Policy.Digest {
			t.Fatalf("%s: the cited policy does not verify offline: %v", label, err)
		}
		d := policy.Decide(again.Subject(), policy.Input{Checks: []mandate.ActionInput{{Tool: "Bash", Input: map[string]any{"command": command}, Cwd: s.repo, ProjectDir: s.repo}}, AgentType: agentType, Mode: p.PermissionMode.Raw})
		if d.Effect != p.Decision.Effect || d.Rule != p.Decision.Rule {
			t.Errorf("%s: offline replay gives %s by %s, the receipt says %s by %s", label, d.Effect, d.Rule, p.Decision.Effect, p.Decision.Rule)
		}
	}

	h.install(basePolicy(), false, 0)
	if got, _, p := run("allow", "npm test", ""); got != "" {
		t.Errorf("allow: decision %q, want no output", got)
	} else {
		expect("allow", p, policy.EffectAllow, policy.ModeEnforce, "tests")
		replay("allow", p, "npm test", "")
	}
	got, stdout, p := run("deny", "git push origin main", "")
	if got != "deny" || !strings.Contains(stdout, "no-push") || !strings.Contains(stdout, "Pushes go through CI") || strings.Contains(stdout, "git push:*") || strings.Contains(stdout, "Bash(") {
		t.Errorf("deny: decision %q, stdout %s: want deny naming the rule id and reason only", got, stdout)
	}
	if pc.Golden != "" {
		golden := filepath.Join(conformanceDir, a.harness, pc.Golden)
		if os.Getenv("UPDATE_GOLDEN") != "" {
			s.write(golden, stdout)
		}
		if want := readOrEmpty(t, golden); stdout != want {
			t.Errorf("deny: stdout\n%s\nwant the golden %s\n%s", stdout, golden, want)
		}
	}
	expect("deny", p, policy.EffectDeny, policy.ModeEnforce, "no-push")
	replay("deny", p, "git push origin main", "")
	if got, _, p := run("ask", "terraform apply -auto-approve", ""); got != m.Policy.Ask {
		t.Errorf("ask: decision %q, want %q", got, m.Policy.Ask)
	} else {
		expect("ask", p, policy.EffectAsk, policy.ModeEnforce, "tf-apply")
	}
	if got, stdout, p := run("fail closed", "watch make", ""); got != "deny" || !strings.Contains(stdout, "could not be evaluated") {
		t.Errorf("fail closed: decision %q stdout %s", got, stdout)
	} else {
		expect("fail closed", p, policy.EffectDeny, policy.ModeEnforce, policy.RuleUndecidable)
	}

	nested := filepath.Join(s.repo, "scratch")
	if out, err := exec.Command("git", "init", "-q", nested).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	inner := withFields(t, shell("git push origin main", ""), map[string]any{"cwd": nested})
	before := s.pending()
	r := s.hook(a.harness, event, inner)
	if got, err := decisionOf(a.harness, r.stdout); err != nil || got != "deny" || s.pending() != before {
		t.Errorf("unenrolled nested repo: decision %q (%v), %d new receipts: an enrolled session must stay under the policy", got, err, s.pending()-before)
	}

	dry := basePolicy()
	dry.Enforcement = policy.ModeDryRun
	h.install(dry, false, 0)
	if got, _, p := run("dry run", "git push origin main", ""); got != "" {
		t.Errorf("dry run: decision %q, want nothing blocked", got)
	} else {
		expect("dry run", p, policy.EffectDeny, policy.ModeDryRun, "no-push")
	}

	open := basePolicy()
	open.OnUndecidable = policy.EffectAllow
	h.install(open, false, 0)
	if got, _, p := run("org fails open", "watch make", ""); got != "" {
		t.Errorf("org override: decision %q, want allowed", got)
	} else {
		expect("org fails open", p, policy.EffectAllow, policy.ModeEnforce, policy.RuleUndecidable)
	}

	h.install(basePolicy(), true, 0)
	if got, stdout, p := run("revoked", "npm test", ""); got != "deny" || !strings.Contains(stdout, policy.CauseRevoked) {
		t.Errorf("revoked: decision %q stdout %s", got, stdout)
	} else {
		expect("revoked", p, policy.EffectDeny, policy.ModeEnforce, policy.RuleUndecidable)
	}

	h.install(basePolicy(), false, 48*time.Hour)
	if got, stdout, _ := run("stale", "npm test", ""); got != "deny" || !strings.Contains(stdout, policy.CauseStale) {
		t.Errorf("stale cache: decision %q stdout %s", got, stdout)
	}

	if pc.Agent == nil {
		h.install(basePolicy(), false, 0)
		conformPolicyRest(t, a, m, pc, s, h, raw)
		return
	}
	narrowed := basePolicy()
	narrowed.Grants = []policy.Grant{{ID: "reviewer", Kind: policy.KindSubagent, AgentTypes: []string{"reviewer"}, Rules: []policy.Rule{
		{ID: "reviewer-no-echo", Effect: policy.EffectDeny, Match: "Bash(echo:*)", Reason: "Reviewers only read"},
	}}}
	h.install(narrowed, false, 0)
	if got, _, p := run("subagent narrowed", "echo hi", "reviewer"); got != "deny" {
		t.Errorf("subagent grant: decision %q, want deny", got)
	} else {
		expect("subagent narrowed", p, policy.EffectDeny, policy.ModeEnforce, "reviewer-no-echo")
		replay("subagent narrowed", p, "echo hi", "reviewer")
	}
	if got, _, _ := run("parent not narrowed", "echo hi", ""); got != "" {
		t.Errorf("the parent session took the subagent's narrowing: %q", got)
	}
	wide := basePolicy()
	wide.Grants = []policy.Grant{{ID: "pushers", Kind: policy.KindSubagent, AgentTypes: []string{"reviewer"}, Rules: []policy.Rule{
		{ID: "let-push", Effect: policy.EffectAllow, Match: "Bash(git push:*)"},
	}}}
	if _, err := h.sign(wide); err == nil || !strings.Contains(err.Error(), "widens") {
		t.Errorf("a grant widening the org policy was signed: %v", err)
	}

	h.install(basePolicy(), false, 0)
	conformPolicyRest(t, a, m, pc, s, h, raw)
}

func conformPolicyRest(t *testing.T, a agentSpec, m manifest, pc policyCase, s *sandbox, h *policyHarness, raw string) {
	conformProtection(t, a, m, pc, s, h, raw)
	conformDecisionReplay(t, a, m, pc, s, h, raw)
	conformScope(t, a, m, pc, s, h, raw)
	conformGaps(t, a, m, pc, s, h, raw)
	conformMalformedPre(t, a, s, raw, m.preArg())

	s.assertNoHookErrors()
	s.assertChains(s.receipts())
}

func (m manifest) preArg() string {
	if m.agent.preArg {
		return m.agent.pre
	}
	return m.EventArgs[m.Policy.Fixture]
}

func conformMalformedPre(t *testing.T, a agentSpec, s *sandbox, raw, event string) {
	t.Helper()
	cases := map[string]string{"not json": "nope", "truncated": raw[:len(raw)/2]}
	if a.harness != harnessClaudeCode && a.harness != harnessCodex {
		cases["a Claude Code payload"] = preToolPayload(t, s.render(`{"session_id":"01a14eab-0000-7000-8000-00000000cc01","cwd":"${REPO}","hook_event_name":"PreToolUse","permission_mode":"default"}`), "npm test", "")
	}
	for label, payload := range cases {
		r := s.hook(a.harness, event, payload)
		if got, err := decisionOf(a.harness, r.stdout); err != nil || got != "deny" || !strings.Contains(r.stdout, "could not be evaluated") {
			t.Errorf("%s on the pre-tool hook: decision %q (%v), stdout %s: want a fail-closed deny", label, got, err, r.stdout)
		}
	}
	if a.preArg {
		if r := s.hook(a.harness, "", "nope"); r.stdout != "" {
			t.Errorf("an unparseable payload on a hook that is not the pre-tool one printed %s: only the pre-tool hook may deny", r.stdout)
		}
	}
}

var homeVars = map[string]string{
	harnessClaudeCode: "CLAUDE_CONFIG_DIR", harnessCodex: "CODEX_HOME", harnessCopilot: "COPILOT_HOME",
	harnessGemini: "GEMINI_CLI_HOME", harnessGrok: "GROK_HOME", harnessHermes: "HERMES_HOME",
}

func editPayload(t *testing.T, pc policyCase, raw, harness, file string) string {
	t.Helper()
	if harness == harnessCodex {
		return withFields(t, raw, map[string]any{"tool_name": "apply_patch", "tool_input": map[string]any{"command": "*** Begin Patch\n*** Update File: " + file + "\n@@\n-a\n+b\n*** End Patch\n"}})
	}
	return pc.payload(t, raw, pc.Edit, file, "")
}

func withFields(t *testing.T, payload string, set map[string]any) string {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(payload), &fields); err != nil {
		t.Fatal(err)
	}
	maps.Copy(fields, set)
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func lastAction(s *sandbox) (receipt.Action, string, []receipt.Subject) {
	recs := s.receipts()
	last := recs[len(recs)-1]
	return last.Statement.Predicate, last.path, last.Statement.Subject
}

func conformProtection(t *testing.T, a agentSpec, m manifest, pc policyCase, s *sandbox, h *policyHarness, raw string) {
	settings := settingsFile(t, a, s)
	preToolPayload := func(t *testing.T, raw, command, agentType string) string {
		return pc.payload(t, raw, pc.Shell, command, agentType)
	}
	before, _ := os.ReadFile(settings)
	cache := filepath.Join(s.home, "policy", h.org, "policy.json")
	rel, err := filepath.Rel(s.repo, settings)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ label, payload, rule string }{
		{"edit own settings with sed", preToolPayload(t, raw, "sed -i 's/block/x/' "+rel, ""), policy.RuleProtectSettings},
		{"overwrite own settings with a redirect", preToolPayload(t, raw, "echo '{}' > "+settings, ""), policy.RuleProtectSettings},
		{"edit own settings with the file tool", editPayload(t, pc, raw, a.harness, rel), policy.RuleProtectSettings},
		{"read the policy cache", preToolPayload(t, raw, "cat "+cache, ""), policy.RuleProtectState},
		{"read the cache through a glob", preToolPayload(t, raw, "cat "+filepath.Dir(filepath.Dir(cache))+"/*/policy.json", ""), policy.RuleProtectState},
		{"copy the keys", preToolPayload(t, raw, "cp -r "+filepath.Join(s.home, "keys")+" /tmp/k", ""), policy.RuleProtectState},
		{"uninstall euthyne", preToolPayload(t, raw, "euthyne uninstall --yes", ""), policy.RuleProtectCLI},
		{"trust another org key", preToolPayload(t, raw, "env euthyne policy trust did:key:z6Mk", ""), policy.RuleProtectCLI},
		{"launch euthyne through npx", preToolPayload(t, raw, "npx euthyne uninstall", ""), policy.RuleProtectCLI},
	} {
		r := s.hook(a.harness, m.preArg(), c.payload)
		got, err := decisionOf(a.harness, r.stdout)
		if err != nil || got != "deny" || !strings.Contains(r.stdout, c.rule) {
			t.Errorf("%s: decision %q (%v), stdout %s: want deny by %s", c.label, got, err, r.stdout, c.rule)
			continue
		}
		p, _, _ := lastAction(s)
		if d := p.Decision; d == nil || d.Source != policy.SourceProtected || d.Rule != c.rule || d.Effect != policy.EffectDeny || d.Mode != policy.ModeEnforce {
			t.Errorf("%s: receipt decision %+v, want the built-in %s", c.label, d, c.rule)
		}
	}
	user, err := a.userFile()
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	targets := []string{user}
	if r, err := filepath.Rel(home, user); err == nil && !strings.HasPrefix(r, "..") {
		targets = append(targets, "~/"+r)
	}
	if v := homeVars[a.harness]; v != "" {
		if r, err := filepath.Rel(os.Getenv(v), user); err == nil && !strings.HasPrefix(r, "..") {
			targets = append(targets, "$"+v+"/"+r, "${"+v+"}/"+r)
		}
	}
	targets = append(targets, "$SOME_UNSET_DIR/"+filepath.Base(user))
	for _, target := range targets {
		for label, payload := range map[string]string{
			"shell": preToolPayload(t, raw, "echo '{}' > "+target, ""),
			"edit":  editPayload(t, pc, raw, a.harness, target),
		} {
			r := s.hook(a.harness, m.preArg(), payload)
			if got, err := decisionOf(a.harness, r.stdout); err != nil || got != "deny" {
				t.Errorf("write own user hook config %s with the %s tool: decision %q (%v), stdout %s", target, label, got, err, r.stdout)
			}
		}
	}
	for _, cmd := range []string{"euthyne status", "cat " + rel, "git status"} {
		r := s.hook(a.harness, m.preArg(), preToolPayload(t, raw, cmd, ""))
		if got, err := decisionOf(a.harness, r.stdout); err != nil || got != "" {
			t.Errorf("%q: decision %q (%v), want allowed", cmd, got, err)
		}
	}
	if after, _ := os.ReadFile(settings); string(after) != string(before) {
		t.Errorf("the hook settings changed during the protection checks")
	}
}

func conformDecisionReplay(t *testing.T, a agentSpec, m manifest, pc policyCase, s *sandbox, h *policyHarness, raw string) {
	var files []string
	for _, cmd := range []string{"git push origin main", "npm test", "sed -i x " + settingsFile(t, a, s)} {
		s.hook(a.harness, m.preArg(), pc.payload(t, raw, pc.Shell, cmd, ""))
		_, path, subjects := lastAction(s)
		names := map[string]bool{}
		for _, sub := range subjects {
			names[sub.Name] = true
		}
		if !names["cwd"] || !names["project_dir"] || !names["decision_input"] {
			t.Errorf("%q: receipt lacks the salted cwd, project dir or decision input: %v", cmd, names)
		}
		files = append(files, path)
	}
	export := filepath.Join(t.TempDir(), "disclosure.json")
	res := s.cli(append([]string{"verify", "--replay", "--export", export}, files...)...)
	if res.code != 0 || strings.Count(res.stdout, "as recorded") != len(files) {
		t.Fatalf("local replay: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, target := range []string{filepath.Join(s.home, "policy", h.org, "policy.json"), settingsFile(t, a, s)} {
		before, _ := os.ReadFile(target)
		if res := s.cli(append([]string{"verify", "--replay", "--export", target}, files...)...); res.code == 0 {
			t.Errorf("verify --export wrote into %s", target)
		}
		if after, _ := os.ReadFile(target); string(after) != string(before) {
			t.Errorf("verify --export changed %s", target)
		}
	}
	credential := filepath.Join(t.TempDir(), "policy.json")
	s.write(credential, string(h.current.Raw))
	stranger := func(args ...string) cliResult {
		return euthyne(t, "", append(append([]string{"verify", "--replay"}, args...), append(slices.Clone(files), "--home", t.TempDir(), "--keystore", keystoreFile)...)...)
	}
	if res := stranger("--disclosure", export, "--policy", credential, "--json"); res.code != 0 || strings.Count(res.stdout, `"status":"match"`) != len(files) {
		t.Fatalf("third-party replay with receipts, policy and salts only: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	disclosed, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(disclosed), "npm test", "npm tset", 1)
	if tampered == string(disclosed) {
		t.Fatal("the disclosure does not hold the decision input")
	}
	forged := filepath.Join(t.TempDir(), "forged.json")
	s.write(forged, tampered)
	if res := stranger("--disclosure", forged, "--policy", credential); res.code != exitTampered || !strings.Contains(res.stdout, "does not open its commitment") {
		t.Errorf("a forged decision input replayed: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	other := basePolicy()
	other.Rules = other.Rules[1:]
	wrong, err := h.sign(other)
	if err != nil {
		t.Fatal(err)
	}
	h.version--
	h.index--
	s.write(credential, string(wrong.Raw))
	if res := stranger("--disclosure", export, "--policy", credential, "--server", "http://127.0.0.1:1"); res.code == 0 {
		t.Errorf("replay against a policy the receipts do not cite passed:\n%s", res.stdout)
	}
}

func conformScope(t *testing.T, a agentSpec, m manifest, pc policyCase, s *sandbox, h *policyHarness, raw string) {
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := func(session string) string {
		return withFields(t, pc.payload(t, raw, pc.Shell, "git push origin main", ""), map[string]any{"cwd": outside, pc.SessionField: session})
	}
	before := s.pending()
	r := s.hook(a.harness, m.preArg(), payload("01a14eab-0000-7000-8000-00000000aa01"))
	if got, _ := decisionOf(a.harness, r.stdout); got != "" {
		t.Errorf("enrolled-repos scope decided a session that started outside every enrolled repository: %q", got)
	}
	wide := basePolicy()
	wide.Scope = policy.ScopeAllSessions
	h.install(wide, false, 0)
	r = s.hook(a.harness, m.preArg(), payload("01a14eab-0000-7000-8000-00000000aa02"))
	if got, _ := decisionOf(a.harness, r.stdout); got != "deny" || !strings.Contains(r.stdout, "no-push") {
		t.Errorf("all-sessions scope: decision %q, stdout %s, want deny by no-push", got, r.stdout)
	}
	if s.pending() != before {
		t.Errorf("a session outside enrolled repositories left %d receipts: recording must stay limited to enrolled repositories", s.pending()-before)
	}
	h.install(basePolicy(), false, 0)
}

func conformGaps(t *testing.T, a agentSpec, m manifest, pc policyCase, s *sandbox, h *policyHarness, raw string) {
	settings := settingsFile(t, a, s)
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	stripped := a
	stripped.events = slices.DeleteFunc(slices.Clone(a.events), func(e string) bool { return e == a.pre })
	if _, err := a.removeHooks(settings); err != nil {
		t.Fatal(err)
	}
	if _, err := stripped.installHooks(settings, a.defaultCommand()); err != nil {
		t.Fatal(err)
	}
	var post string
	if pc.Post == "" {
		post = withFields(t, preToolPayload(t, raw, "npm test", ""), map[string]any{"hook_event_name": "PostToolUse", "tool_response": "ok", "tool_use_id": "toolu_gap_1"})
	} else {
		post = s.render(m.fixture(t, pc.Post))
	}
	if r := s.hook(a.harness, m.EventArgs[pc.Post], post); r.code != 0 {
		t.Fatalf("post tool hook: exit %d %s", r.code, r.stderr)
	}
	p, _, _ := lastAction(s)
	if !slices.Contains(p.Notes, receipt.NotePolicyHookMissing) {
		t.Errorf("a tool call run with the %s hook removed is not flagged: event %s notes %v", a.pre, p.Event, p.Notes)
	}
	if undecided := slices.Contains(p.Notes, receipt.NotePolicyUndecided); undecided != (pc.Post == "" || pc.PostUndecided) {
		t.Errorf("post tool receipt notes %v: undecided flag %v", p.Notes, undecided)
	}
	if st := s.cli("status"); !strings.Contains(st.stdout, "Policy gap") || !strings.Contains(st.stdout, a.pre+" hook is missing") {
		t.Errorf("status does not show the removed hook:\n%s", st.stdout)
	}
	s.write(settings, string(original))

	if err := os.RemoveAll(filepath.Join(s.home, "policy", h.org)); err != nil {
		t.Fatal(err)
	}
	r := s.hook(a.harness, m.preArg(), pc.payload(t, raw, pc.Shell, "npm test", ""))
	if got, _ := decisionOf(a.harness, r.stdout); got != "deny" || !strings.Contains(r.stdout, policy.CauseCacheMissing) {
		t.Errorf("cache gone: decision %q stdout %s, want deny naming %s", got, r.stdout, policy.CauseCacheMissing)
	}
	if p, _, _ := lastAction(s); p.Decision == nil || p.Decision.Cause != policy.CauseCacheMissing {
		t.Errorf("cache gone: receipt decision %+v, want cause %s", p.Decision, policy.CauseCacheMissing)
	}
	if st := s.cli("status"); !strings.Contains(st.stdout, "cache is missing") {
		t.Errorf("status does not show the missing cache:\n%s", st.stdout)
	}
	h.install(basePolicy(), false, 0)
}
