package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

const testStatusURL = "https://api.euthyne.test/v1/orgs/acme/policy-status"

var testNow = time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)

func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func testSubject() Subject {
	return Subject{
		ID: OrgPrefix + "acme", Policy: "default", Version: 1, Language: Language,
		Enforcement: ModeEnforce, OnUndecidable: EffectDeny, DefaultEffect: EffectAllow,
		RefreshSeconds: 900, GraceSeconds: 3600,
		Rules: []Rule{
			{ID: "no-push", Effect: EffectDeny, Match: "Bash(git push:*)", Reason: "Pushes go through CI"},
			{ID: "env", Effect: EffectDeny, Match: "Read(./.env)", Reason: "Secrets stay out"},
			{ID: "prod-db", Effect: EffectAsk, Match: "mcp__prod", Reason: "Production needs a human"},
			{ID: "tests", Effect: EffectAllow, Match: "Bash(npm test:*)"},
			{ID: "no-bypass", Effect: EffectDeny, Match: "Mode(bypassPermissions)", Reason: "Bypass is off limits"},
		},
	}
}

func signTest(t *testing.T, priv ed25519.PrivateKey, sub Subject, index int) Signed {
	t.Helper()
	did := mandate.DIDKey(priv.Public().(ed25519.PublicKey))
	idx := strconv.Itoa(index)
	c := Credential{
		Context: []string{mandate.ContextVC, ContextPolicy}, Type: []string{"VerifiableCredential", CredentialType},
		ID: ID(sub.Policy, sub.Version), Issuer: did,
		ValidFrom: testNow.Add(time.Duration(index-1) * time.Second).Format(time.RFC3339), ValidUntil: testNow.AddDate(0, 0, 30).Format(time.RFC3339),
		CredentialStatus:  StatusEntry{ID: testStatusURL + "#" + idx, Type: StatusEntryType, StatusPurpose: PurposeRevoke, StatusListIndex: idx, StatusListCredential: testStatusURL},
		CredentialSubject: sub,
	}
	s, err := Sign(c, priv, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func statusTest(t *testing.T, priv ed25519.PrivateKey, at time.Time, revoked ...int) SignedStatus {
	t.Helper()
	l, err := NewStatusList(testStatusURL, mandate.DIDKey(priv.Public().(ed25519.PublicKey)), revoked, at)
	if err != nil {
		t.Fatal(err)
	}
	s, err := SignStatus(l, priv, at)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func bash(cmd string) Input {
	return Input{Checks: []mandate.ActionInput{{Tool: "Bash", Input: map[string]any{"command": cmd}, Cwd: "/repo", ProjectDir: "/repo"}}, Mode: "default"}
}

func TestSignParseAndTamper(t *testing.T) {
	priv := testKey(t)
	s := signTest(t, priv, testSubject(), 1)
	again, err := Parse(s.Raw)
	if err != nil || again.Digest != s.Digest || !bytes.Equal(again.Issuer, priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("round trip: %v", err)
	}
	tampered := bytes.Replace(s.Raw, []byte(`"deny"`), []byte(`"allow"`), 1)
	if _, err := Parse(tampered); err == nil {
		t.Fatal("a tampered policy verified")
	}
	other := testKey(t)
	c := s.Credential
	c.Issuer = mandate.DIDKey(other.Public().(ed25519.PublicKey))
	if _, err := Sign(c, priv, testNow); err == nil {
		t.Fatal("signed a policy naming another issuer")
	}
}

func TestRejectsUnsupportedGrammar(t *testing.T) {
	priv := testKey(t)
	for name, mutate := range map[string]func(*Subject){
		"classify effect":   func(s *Subject) { s.Rules[0].Effect = "classify" },
		"unknown effect":    func(s *Subject) { s.Rules[0].Effect = "flag" },
		"deny lacks reason": func(s *Subject) { s.Rules[0].Reason = "" },
		"duplicate id":      func(s *Subject) { s.Rules[1].ID = "no-push" },
		"bad match":         func(s *Subject) { s.Rules[0].Match = "Bash(" },
		"mode allow":        func(s *Subject) { s.Rules[4].Effect = EffectAllow },
		"bad enforcement":   func(s *Subject) { s.Enforcement = "block" },
		"other language":    func(s *Subject) { s.Language = "cedar" },
	} {
		sub := testSubject()
		mutate(&sub)
		did := mandate.DIDKey(priv.Public().(ed25519.PublicKey))
		c := Credential{
			Context: []string{mandate.ContextVC, ContextPolicy}, Type: []string{"VerifiableCredential", CredentialType},
			ID: ID(sub.Policy, sub.Version), Issuer: did, ValidFrom: testNow.Format(time.RFC3339), ValidUntil: testNow.Add(time.Hour).Format(time.RFC3339),
			CredentialStatus:  StatusEntry{ID: testStatusURL + "#1", Type: StatusEntryType, StatusPurpose: PurposeRevoke, StatusListIndex: "1", StatusListCredential: testStatusURL},
			CredentialSubject: sub,
		}
		if _, err := Sign(c, priv, testNow); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestDecide(t *testing.T) {
	sub := testSubject()
	for _, c := range []struct {
		name   string
		in     Input
		effect string
		rule   string
		source string
	}{
		{"deny rule", bash("git push origin main"), EffectDeny, "no-push", SourceRule},
		{"deny inside a chain", bash("npm test && git push"), EffectDeny, "no-push", SourceRule},
		{"allow rule", bash("npm test -- --watch=false"), EffectAllow, "tests", SourceRule},
		{"default", bash("ls"), EffectAllow, RuleDefault, SourceDefault},
		{"undecidable fails closed", bash("watch make"), EffectDeny, RuleUndecidable, SourceUndecidable},
		{"ask on mcp", Input{Checks: []mandate.ActionInput{{Tool: "mcp__prod__query"}}, Mode: "default"}, EffectAsk, "prod-db", SourceRule},
		{"file deny", Input{Checks: []mandate.ActionInput{{Tool: "Read", Input: map[string]any{"file_path": "/repo/.env"}, Cwd: "/repo", ProjectDir: "/repo"}}, Mode: "default"}, EffectDeny, "env", SourceRule},
		{"mode deny", Input{Checks: []mandate.ActionInput{{Tool: "Bash", Input: map[string]any{"command": "ls"}}}, Mode: "bypassPermissions"}, EffectDeny, "no-bypass", SourceRule},
		{"no checks", Input{}, EffectDeny, RuleUndecidable, SourceUndecidable},
		{"partial patch", Input{Checks: []mandate.ActionInput{{Tool: "Edit", Input: map[string]any{"file_path": "/repo/a"}}}, Partial: true}, EffectDeny, RuleUndecidable, SourceUndecidable},
	} {
		d := Decide(sub, c.in)
		if d.Effect != c.effect || d.Rule != c.rule || d.Source != c.source || !d.Enforced {
			t.Errorf("%s: %+v, want %s by %s (%s)", c.name, d, c.effect, c.rule, c.source)
		}
	}
	sub.OnUndecidable = EffectAllow
	if d := Decide(sub, bash("watch make")); d.Effect != EffectAllow || d.Source != SourceUndecidable {
		t.Errorf("org override to fail open: %+v", d)
	}
	sub.Enforcement = ModeDryRun
	if d := Decide(sub, bash("git push")); d.Blocks() || d.Effect != EffectDeny {
		t.Errorf("dry run blocks or forgets the would-be deny: %+v", d)
	}
}

func TestBlockMessageNamesRuleAndReasonOnly(t *testing.T) {
	d := Decide(testSubject(), bash("git push"))
	msg := d.Message()
	if !strings.Contains(msg, "no-push") || !strings.Contains(msg, "Pushes go through CI") || strings.Contains(msg, "git push:*") || strings.Contains(msg, "Bash(") {
		t.Fatalf("message %q", msg)
	}
}

func TestGrantsNarrowAndCannotWiden(t *testing.T) {
	priv := testKey(t)
	sub := testSubject()
	sub.Grants = []Grant{
		{ID: "contractors", Kind: KindTeam, Members: []string{"github:jdoe", "github:ann"}, DefaultEffect: EffectAsk, Rules: []Rule{}},
		{ID: "reviewer", Kind: KindSubagent, AgentTypes: []string{"code-reviewer"}, Rules: []Rule{{ID: "rev-no-edit", Effect: EffectDeny, Match: "Edit", Reason: "Reviewers do not edit"}}},
		{ID: "jdoe", Kind: KindPerson, Members: []string{"github:jdoe"}, Rules: []Rule{{ID: "jdoe-tests", Effect: EffectAllow, Match: "Bash(npm test:*)"}}},
	}
	s := signTest(t, priv, sub, 1)
	got := s.Subject()
	ls := bash("ls")
	if d := Decide(got, ls); d.Effect != EffectAllow {
		t.Errorf("org member outside grants: %+v", d)
	}
	ls.Human = "github:jdoe"
	if d := Decide(got, ls); d.Effect != EffectAsk || d.Source != SourceDefault {
		t.Errorf("team grant narrows the default to ask: %+v", d)
	}
	push := bash("git push")
	push.Human = "github:jdoe"
	if d := Decide(got, push); d.Effect != EffectDeny || d.Rule != "no-push" {
		t.Errorf("a person grant's allow cannot lift an org deny: %+v", d)
	}
	edit := Input{Checks: []mandate.ActionInput{{Tool: "Edit", Input: map[string]any{"file_path": "/repo/a.go"}, Cwd: "/repo"}}, AgentType: "code-reviewer", Mode: "default"}
	if d := Decide(got, edit); d.Effect != EffectDeny || d.Rule != "rev-no-edit" {
		t.Errorf("subagent grant: %+v", d)
	}
	edit.AgentType = ""
	if d := Decide(got, edit); d.Effect != EffectAllow {
		t.Errorf("the parent agent is not narrowed by a subagent grant: %+v", d)
	}

	for name, g := range map[string]Grant{
		"allow the org does not allow": {ID: "w1", Kind: KindPerson, Members: []string{"github:x"}, Rules: []Rule{{ID: "w1-push", Effect: EffectAllow, Match: "Bash(git push:*)"}}},
		"looser default":               {ID: "w2", Kind: KindTeam, Members: []string{"github:x"}, DefaultEffect: EffectAllow, Rules: []Rule{}},
		"looser undecidable":           {ID: "w3", Kind: KindSubagent, AgentTypes: []string{"x"}, OnUndecidable: EffectAllow, Rules: []Rule{}},
	} {
		wide := testSubject()
		if name == "looser default" {
			wide.DefaultEffect = EffectAsk
		}
		wide.Grants = []Grant{g}
		did := mandate.DIDKey(priv.Public().(ed25519.PublicKey))
		c := Credential{
			Context: []string{mandate.ContextVC, ContextPolicy}, Type: []string{"VerifiableCredential", CredentialType},
			ID: ID(wide.Policy, wide.Version), Issuer: did, ValidFrom: testNow.Format(time.RFC3339), ValidUntil: testNow.Add(time.Hour).Format(time.RFC3339),
			CredentialStatus:  StatusEntry{ID: testStatusURL + "#1", Type: StatusEntryType, StatusPurpose: PurposeRevoke, StatusListIndex: "1", StatusListCredential: testStatusURL},
			CredentialSubject: wide,
		}
		if _, err := Sign(c, priv, testNow); err == nil || !strings.Contains(err.Error(), "widens") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStatusListAndCache(t *testing.T) {
	priv := testKey(t)
	home := t.TempDir()
	cache, err := NewCache(home, "acme")
	if err != nil {
		t.Fatal(err)
	}
	v1 := signTest(t, priv, testSubject(), 1)
	if err := cache.Store("acme", v1, statusTest(t, priv, testNow), testNow); err != nil {
		t.Fatal(err)
	}
	a, err := cache.Load("acme", testNow.Add(time.Minute))
	if err != nil || a == nil || a.Unusable != "" {
		t.Fatalf("load: %+v %v", a, err)
	}
	if a, _ := cache.Load("acme", testNow.Add(900*time.Second+2*time.Hour)); a.Unusable != CauseStale {
		t.Errorf("not refreshed past refresh + grace: %q", a.Unusable)
	}
	if a, _ := cache.Load("acme", testNow.AddDate(0, 0, 31)); a.Unusable != CauseExpired && a.Unusable != CauseStale {
		t.Errorf("past validUntil: %q", a.Unusable)
	}

	revoked := statusTest(t, priv, testNow.Add(time.Minute), 1)
	if err := cache.Store("acme", v1, revoked, testNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if a, _ := cache.Load("acme", testNow.Add(2*time.Minute)); a.Unusable != CauseRevoked {
		t.Errorf("revoked: %q", a.Unusable)
	}
	sub := testSubject()
	if d := Unavailable(&sub, CauseRevoked); d.Effect != EffectDeny || !d.Blocks() {
		t.Errorf("a revoked policy must fail closed: %+v", d)
	}
	sub.OnUndecidable = EffectAllow
	if d := Unavailable(&sub, CauseRevoked); d.Effect != EffectDeny {
		t.Errorf("onUndecidable allow cannot reopen a revoked policy: %+v", d)
	}
	if d := Unavailable(&sub, CauseStale); d.Effect != EffectAllow {
		t.Errorf("the org may choose to fail open when stale: %+v", d)
	}
	if err := cache.Store("acme", v1, statusTest(t, priv, testNow.Add(2*time.Minute)), testNow.Add(2*time.Minute)); !errors.Is(err, ErrRollback) {
		t.Errorf("un-revoking: %v", err)
	}
	if err := cache.Store("acme", v1, statusTest(t, priv, testNow.Add(-time.Hour)), testNow); !errors.Is(err, ErrRollback) {
		t.Errorf("older status list: %v", err)
	}

	next := testSubject()
	next.Version, next.Previous = 2, &v1.Digest
	v2 := signTest(t, priv, next, 2)
	if err := cache.Store("acme", v2, statusTest(t, priv, testNow.Add(3*time.Minute), 1), testNow.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := cache.Store("acme", v1, statusTest(t, priv, testNow.Add(4*time.Minute), 1), testNow.Add(4*time.Minute)); !errors.Is(err, ErrRollback) {
		t.Errorf("older version: %v", err)
	}
	other := testKey(t)
	foreign := signTest(t, other, func() Subject { s := testSubject(); s.Version, s.Previous = 3, &v2.Digest; return s }(), 3)
	if err := cache.Store("acme", foreign, statusTest(t, other, testNow.Add(5*time.Minute), 1), testNow.Add(5*time.Minute)); err == nil {
		t.Error("accepted a policy from another issuer than the pinned one")
	}
	older := testSubject()
	older.Policy = "legacy"
	if err := cache.Store("acme", signTest(t, priv, older, 1), statusTest(t, priv, testNow.Add(6*time.Minute), 1), testNow); !errors.Is(err, ErrRollback) {
		t.Errorf("an older policy under another id replaced the cached one: %v", err)
	}
	if err := cache.Store("acme", signTest(t, priv, older, 3), statusTest(t, priv, testNow.Add(6*time.Minute), 1), testNow); err == nil || !strings.Contains(err.Error(), "does not revoke the superseded") {
		t.Errorf("a newer policy that leaves the superseded one unrevoked: %v", err)
	}
	if err := cache.Store("other-org", v2, statusTest(t, priv, testNow.Add(5*time.Minute), 1), testNow); err == nil {
		t.Error("accepted another org's policy")
	}
}

func pinTest(t *testing.T, p Signed, st SignedStatus) Pin {
	t.Helper()
	pin, err := Pin{}.Next(p, st)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

func TestPinAdmitsOnlyNewerPoliciesFromThePinnedKey(t *testing.T) {
	priv := testKey(t)
	v1 := signTest(t, priv, testSubject(), 1)
	next := testSubject()
	next.Version, next.Previous = 2, &v1.Digest
	v2 := signTest(t, priv, next, 2)
	pin := pinTest(t, v2, statusTest(t, priv, testNow.Add(time.Minute), 1))
	if err := pin.Admits(v2); err != nil {
		t.Fatalf("the pinned policy itself: %v", err)
	}
	if err := pin.Admits(v1); !errors.Is(err, ErrRollback) {
		t.Errorf("an older policy after the cache was wiped: %v", err)
	}
	otherKey := testKey(t)
	other := signTest(t, otherKey, testSubject(), 3)
	if err := pin.Admits(other); !errors.Is(err, ErrNotPinned) {
		t.Errorf("another org key: %v", err)
	}
	if err := pin.AdmitsStatus(statusTest(t, otherKey, testNow.Add(time.Hour))); !errors.Is(err, ErrNotPinned) {
		t.Errorf("another key's status list: %v", err)
	}
	trusted := pin.Retrust("acme", other.Credential.Issuer, testNow)
	if err := trusted.Admits(other); err != nil {
		t.Errorf("a key trusted with euthyne policy trust: %v", err)
	}
}

func otherListStatus(t *testing.T, priv ed25519.PrivateKey, at time.Time, revoked ...int) SignedStatus {
	t.Helper()
	l, err := NewStatusList("https://elsewhere.test/v1/orgs/acme/policy-status", mandate.DIDKey(priv.Public().(ed25519.PublicKey)), revoked, at)
	if err != nil {
		t.Fatal(err)
	}
	s, err := SignStatus(l, priv, at)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPinHoldsTheStatusListAndRevocationFloor(t *testing.T) {
	priv := testKey(t)
	v1 := signTest(t, priv, testSubject(), 1)
	next := testSubject()
	next.Version, next.Previous = 2, &v1.Digest
	v2 := signTest(t, priv, next, 2)
	pin := pinTest(t, v2, statusTest(t, priv, testNow.Add(time.Hour), 1, 2))
	if err := pin.AdmitsStatus(statusTest(t, priv, testNow.Add(2*time.Hour), 1, 2)); err != nil {
		t.Fatalf("a newer list keeping the revocations: %v", err)
	}
	if err := pin.AdmitsStatus(statusTest(t, priv, testNow, 1, 2)); !errors.Is(err, ErrRollback) {
		t.Errorf("an older status list replayed: %v", err)
	}
	if err := pin.AdmitsStatus(statusTest(t, priv, testNow.Add(2*time.Hour), 1)); !errors.Is(err, ErrRollback) {
		t.Errorf("a list clearing a pinned revocation: %v", err)
	}
	if err := pin.Admits(v2); !errors.Is(err, ErrRollback) || !pin.RevokedIndex(v2) {
		t.Errorf("a policy whose index is pinned as revoked: %v", err)
	}
	if err := pin.AdmitsStatus(otherListStatus(t, priv, testNow.Add(3*time.Hour))); !errors.Is(err, ErrRollback) {
		t.Errorf("switching to another status list id bypassed the floor: %v", err)
	}

	same := pin.Retrust("acme", pin.Issuer, testNow)
	if err := same.AdmitsStatus(statusTest(t, priv, testNow.Add(2*time.Hour), 1)); !errors.Is(err, ErrRollback) || same.TrustedAt == "" {
		t.Errorf("trusting the same key again dropped its revocation floor: %v", err)
	}
	if err := same.AdmitsStatus(otherListStatus(t, priv, testNow.Add(3*time.Hour))); !errors.Is(err, ErrRollback) {
		t.Errorf("trusting the same key again opened another status list: %v", err)
	}
	newKey := testKey(t)
	newDID := mandate.DIDKey(newKey.Public().(ed25519.PublicKey))
	fresh := pin.Retrust("acme", newDID, testNow)
	if err := fresh.AdmitsStatus(statusTest(t, newKey, testNow)); err != nil {
		t.Errorf("another key's own fresh list was held to the old key's floor: %v", err)
	}
	if _, kept := fresh.Floors[floorKey(pin.Issuer, testStatusURL)]; !kept || fresh.TrustedAt == "" {
		t.Errorf("trusting another key dropped the old key's floor or the trust time: %+v", fresh)
	}
	back := fresh.Retrust("acme", pin.Issuer, testNow)
	if err := back.AdmitsStatus(statusTest(t, priv, testNow.Add(2*time.Hour), 1)); !errors.Is(err, ErrRollback) {
		t.Errorf("returning to the old key forgot its revocations: %v", err)
	}
	if back.OpenList || back.StatusList != testStatusURL || back.Digest != v2.Digest {
		t.Errorf("returning to the old key did not restore its list and high-water: %+v", back)
	}
	if err := back.AdmitsStatus(otherListStatus(t, priv, testNow.Add(3*time.Hour))); !errors.Is(err, ErrRollback) {
		t.Errorf("returning to the old key let another status list in: %v", err)
	}
	if err := back.Admits(v1); !errors.Is(err, ErrRollback) {
		t.Errorf("returning to the old key let an older policy in: %v", err)
	}
	if err := back.Admits(v2); !errors.Is(err, ErrRollback) {
		t.Errorf("returning to the old key let a revoked policy in: %v", err)
	}
	reopened := back
	reopened.OpenList = true
	if err := reopened.Admits(v2); !errors.Is(err, ErrRollback) {
		t.Errorf("an open list let in a policy revoked in the issuer's floor: %v", err)
	}
}

func TestPinRevocationsStayBounded(t *testing.T) {
	priv := testKey(t)
	all := make([]int, 0, 4096)
	for i := range 4096 {
		all = append(all, i)
	}
	pin := pinTest(t, signTest(t, priv, testSubject(), 4097), statusTest(t, priv, testNow, all...))
	raw, err := json.Marshal(pin)
	if err != nil || len(raw) > 2048 {
		t.Fatalf("pin with 4096 revocations is %d bytes: %v", len(raw), err)
	}
	if err := pin.AdmitsStatus(statusTest(t, priv, testNow, all[1:]...)); !errors.Is(err, ErrRollback) {
		t.Errorf("clearing index 0 under a large pinned set: %v", err)
	}
}

func TestRejectsFutureDatedLists(t *testing.T) {
	priv := testKey(t)
	p := signTest(t, priv, testSubject(), 1)
	if err := NotFuture(p, statusTest(t, priv, testNow), testNow); err != nil {
		t.Fatal(err)
	}
	if err := NotFuture(p, statusTest(t, priv, testNow.Add(time.Hour)), testNow); err == nil {
		t.Error("a status list dated an hour ahead would freeze later updates")
	}
	if err := NotFuture(p, statusTest(t, priv, testNow), testNow.Add(-time.Hour)); err == nil {
		t.Error("a policy dated ahead of the clock was accepted")
	}
}
