package capture

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

func replayFixture(t *testing.T, command string, recorded receipt.Decision) (receipt.Statement, Disclosure) {
	t.Helper()
	in := policy.Input{Checks: []mandate.ActionInput{{Tool: "Bash", Input: map[string]any{"command": command}, Cwd: "/p", ProjectDir: "/p"}}}
	r, err := newReplay(in, "/p", "/p")
	if err != nil {
		t.Fatal(err)
	}
	r.Receipt, r.Session = "rcpt_01K7TEST", "s1"
	key := bytes.Repeat([]byte{7}, 32)
	st := receipt.Statement{Subject: r.subjects(key), Predicate: receipt.Action{ID: r.Receipt, Decision: &recorded}}
	return st, r.Disclose(key)
}

func noPolicy(string, string) (policy.Signed, error) { return policy.Signed{}, errors.New("none") }

func TestCheckReplay(t *testing.T) {
	protected := receipt.Decision{Effect: policy.EffectDeny, Mode: policy.ModeEnforce, Tier: receipt.TierRule, Rule: policy.RuleProtectCLI, Source: policy.SourceProtected, Evaluator: policy.Evaluator}
	st, d := replayFixture(t, "euthyne uninstall", protected)
	if r := CheckReplay(st, d, noPolicy); r.Status != ReplayMatch {
		t.Fatalf("honest replay: %+v", r)
	}

	short := d
	short.Fields = map[string]DisclosedField{}
	for k, v := range d.Fields {
		v.Salt = v.Salt[:32]
		short.Fields[k] = v
	}
	if r := CheckReplay(st, short, noPolicy); r.Status != ReplayMismatch || !strings.Contains(r.Detail, "32 bytes") {
		t.Errorf("a 16-byte salt was accepted: %+v", r)
	}

	forged := d
	forged.Fields = map[string]DisclosedField{}
	for k, v := range d.Fields {
		forged.Fields[k] = v
	}
	f := forged.Fields[FieldDecisionInput]
	f.Value = json.RawMessage(strings.Replace(string(f.Value), "uninstall", "status", 1))
	forged.Fields[FieldDecisionInput] = f
	if r := CheckReplay(st, forged, noPolicy); r.Status != ReplayMismatch || !strings.Contains(r.Detail, "does not open") {
		t.Errorf("a forged input was accepted: %+v", r)
	}

	other := d
	other.Receipt = "rcpt_01K7OTHER"
	if r := CheckReplay(st, other, noPolicy); r.Status != ReplayMismatch {
		t.Errorf("a disclosure for another receipt was accepted: %+v", r)
	}

	lie, ld := replayFixture(t, "npm test", protected)
	if r := CheckReplay(lie, ld, noPolicy); r.Status != ReplayMismatch {
		t.Errorf("a protection deny the input does not support replayed as a match: %+v", r)
	}

	missing := receipt.Decision{Effect: policy.EffectDeny, Mode: policy.ModeEnforce, Tier: receipt.TierRule, Rule: policy.RuleUndecidable, Source: policy.SourceUndecidable, Cause: policy.CauseCacheMissing, Evaluator: policy.Evaluator}
	ms, md := replayFixture(t, "npm test", missing)
	if r := CheckReplay(ms, md, noPolicy); r.Status != ReplayNotReplayable {
		t.Errorf("a decision taken without a policy: %+v, want not replayable", r)
	}
}
