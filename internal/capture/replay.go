package capture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/jcs"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	FieldDecisionInput = "decision_input"
	FieldCwd           = "cwd"
	FieldProjectDir    = "project_dir"
	replayDir          = "replay"
)

type Replay struct {
	Receipt string                     `json:"receipt"`
	Session string                     `json:"session"`
	Fields  map[string]json.RawMessage `json:"fields"`
}

func canonicalJSON(v any) (json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(raw)
}

func newReplay(in policy.Input, cwd, project string) (*Replay, error) {
	r := &Replay{Fields: map[string]json.RawMessage{}}
	for field, v := range map[string]any{FieldDecisionInput: in, FieldCwd: cwd, FieldProjectDir: project} {
		c, err := canonicalJSON(v)
		if err != nil {
			return nil, fmt.Errorf("commit %s: %w", field, err)
		}
		r.Fields[field] = c
	}
	return r, nil
}

func (r *Replay) subjects(key []byte) []receipt.Subject {
	out := make([]receipt.Subject, 0, len(r.Fields))
	for _, field := range []string{FieldDecisionInput, FieldCwd, FieldProjectDir} {
		out = append(out, receipt.Commit(key, r.Receipt, field, r.Fields[field]))
	}
	return out
}

func ReplayPath(home, receiptID string) (string, error) {
	if err := receipt.ValidateID(receiptID); err != nil {
		return "", err
	}
	return filepath.Join(home, replayDir, receiptID+".json"), nil
}

func (r *Replay) save(home string) error {
	path, err := ReplayPath(home, r.Receipt)
	if err != nil {
		return err
	}
	if err := keys.ValidateSessionID(r.Session); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := fsutil.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

func LoadReplay(home, receiptID string) (Replay, bool, error) {
	path, err := ReplayPath(home, receiptID)
	if err != nil {
		return Replay{}, false, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Replay{}, false, nil
	}
	if err != nil {
		return Replay{}, false, err
	}
	var r Replay
	if err := json.Unmarshal(raw, &r); err != nil {
		return Replay{}, true, fmt.Errorf("decode %s: %w", path, err)
	}
	return r, true, nil
}

func gapNotes(cfg Config, harness string, ev event, pol policyView, cache keys.SessionCache) []string {
	if !pol.cached || !Enforces(harness) {
		return nil
	}
	var notes []string
	if cfg.HookMissing {
		notes = append(notes, receipt.NotePolicyHookMissing)
	}
	post := ev.eventType == "tool.post" || ev.eventType == "tool.fail"
	if post && ev.tool != nil && ev.tool.UseID != "" && !cache.Decided(ev.session, ev.tool.UseID) {
		notes = append(notes, receipt.NotePolicyUndecided)
	}
	return notes
}

const (
	ReplayMatch         = "match"
	ReplayMismatch      = "mismatch"
	ReplayNotReplayable = "not_replayable"
)

type DisclosedField struct {
	Salt  string          `json:"salt"`
	Value json.RawMessage `json:"value"`
}

type Disclosure struct {
	Receipt string                    `json:"receipt"`
	Fields  map[string]DisclosedField `json:"fields"`
}

type ReplayReport struct {
	Receipt  string `json:"receipt"`
	Status   string `json:"status"`
	Recorded string `json:"recorded,omitempty"`
	Replayed string `json:"replayed,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

func (r Replay) Disclose(sessionKey []byte) Disclosure {
	d := Disclosure{Receipt: r.Receipt, Fields: map[string]DisclosedField{}}
	for field, value := range r.Fields {
		d.Fields[field] = DisclosedField{Salt: hex.EncodeToString(receipt.Salt(sessionKey, r.Receipt, field)), Value: value}
	}
	return d
}

func decisionLine(effect, rule, source, mode string) string {
	return fmt.Sprintf("%s by %s (%s, %s)", effect, rule, source, mode)
}

func CheckReplay(st receipt.Statement, d Disclosure, fetch func(id, digest string) (policy.Signed, error)) ReplayReport {
	a := st.Predicate
	rep := ReplayReport{Receipt: a.ID}
	fail := func(status, format string, args ...any) ReplayReport {
		rep.Status, rep.Detail = status, fmt.Sprintf(format, args...)
		return rep
	}
	if a.Decision == nil {
		return fail(ReplayNotReplayable, "the receipt carries no policy decision")
	}
	rd := a.Decision
	rep.Recorded = decisionLine(rd.Effect, rd.Rule, rd.Source, rd.Mode)
	if d.Receipt != a.ID {
		return fail(ReplayMismatch, "the disclosure is for receipt %s", d.Receipt)
	}
	opened := map[string]json.RawMessage{}
	for _, field := range []string{FieldDecisionInput, FieldCwd, FieldProjectDir} {
		f, ok := d.Fields[field]
		if !ok {
			return fail(ReplayNotReplayable, "the disclosure lacks %s", field)
		}
		digest := ""
		for _, s := range st.Subject {
			if s.Name == field {
				digest = s.Digest["sha256"]
			}
		}
		if digest == "" {
			return fail(ReplayNotReplayable, "the receipt has no %s commitment", field)
		}
		salt, err := hex.DecodeString(f.Salt)
		if err != nil || len(salt) != sha256.Size {
			return fail(ReplayMismatch, "%s salt is not %d bytes of hex", field, sha256.Size)
		}
		value, err := jcs.Canonicalize(f.Value)
		if err != nil {
			return fail(ReplayMismatch, "%s value is not JSON: %v", field, err)
		}
		if receipt.Commitment(salt, value) != digest {
			return fail(ReplayMismatch, "the disclosed %s does not open its commitment", field)
		}
		opened[field] = value
	}
	var in policy.Input
	if err := json.Unmarshal(opened[FieldDecisionInput], &in); err != nil {
		return fail(ReplayMismatch, "decision_input does not decode: %v", err)
	}
	var cwd, project string
	if json.Unmarshal(opened[FieldCwd], &cwd) != nil || json.Unmarshal(opened[FieldProjectDir], &project) != nil {
		return fail(ReplayMismatch, "cwd or project_dir is not a string")
	}
	if len(in.Checks) > 0 && (in.Checks[0].Cwd != cwd || in.Checks[0].ProjectDir != project) {
		return fail(ReplayMismatch, "the decision input was not taken in the committed cwd and project dir")
	}
	enforced := rd.Mode == policy.ModeEnforce
	compare := func(got policy.Decision) ReplayReport {
		mode := policy.ModeDryRun
		if got.Enforced {
			mode = policy.ModeEnforce
		}
		rep.Replayed = decisionLine(got.Effect, got.Rule, got.Source, mode)
		if got.Effect != rd.Effect || got.Rule != rd.Rule || got.Source != rd.Source || mode != rd.Mode {
			rep.Status, rep.Detail = ReplayMismatch, "the policy and the committed input give another decision"
			return rep
		}
		rep.Status = ReplayMatch
		return rep
	}
	if a.Policy == nil {
		got, ok := policy.ProtectedDecision(nil, in)
		switch {
		case ok && rd.Source == policy.SourceProtected:
			got.Enforced = enforced
			return compare(got)
		case rd.Source == policy.SourceProtected:
			return compare(policy.Decision{Effect: policy.EffectAllow, Rule: "-", Source: "-", Enforced: enforced})
		}
		return fail(ReplayNotReplayable, "decided without a usable policy on the device (%s)", rd.Cause)
	}
	p, err := fetch(a.Policy.ID, a.Policy.Digest)
	if err != nil {
		return fail(ReplayNotReplayable, "policy %s: %v", a.Policy.ID, err)
	}
	if p.Digest != a.Policy.Digest || p.Credential.ID != a.Policy.ID {
		return fail(ReplayMismatch, "policy %s %s is not the one the receipt cites", p.Credential.ID, p.Digest)
	}
	sub := p.Subject()
	if rd.Source == policy.SourceUndecidable && rd.Cause != policy.CauseNotDecidable {
		if got, ok := policy.ProtectedDecision(&sub, in); ok {
			return compare(got)
		}
		return replayState(rep, a, p, rd)
	}
	return compare(policy.Decide(sub, in))
}

func replayState(rep ReplayReport, a receipt.Action, p policy.Signed, rd *receipt.Decision) ReplayReport {
	sub := p.Subject()
	at := time.UnixMilli(a.Time)
	grace := time.Duration(sub.GraceSeconds) * time.Second
	_, until, err := p.Credential.Validity()
	rep.Replayed = rep.Recorded
	switch rd.Cause {
	case policy.CauseExpired:
		if err == nil && at.After(until.Add(grace)) {
			rep.Status, rep.Detail = ReplayMatch, "the receipt is dated after the policy's validUntil plus grace"
			return rep
		}
		rep.Status, rep.Detail = ReplayMismatch, "the receipt is dated inside the policy's validity"
		return rep
	case policy.CauseStale:
		checked, err := time.Parse(time.RFC3339, a.Policy.StatusCheckedAt)
		if err == nil && at.After(checked.Add(time.Duration(sub.RefreshSeconds)*time.Second+grace)) {
			rep.Status, rep.Detail = ReplayMatch, "the receipt is dated after the last status check plus refresh and grace"
			return rep
		}
		rep.Status, rep.Detail = ReplayMismatch, "the policy was fresh when the receipt was signed"
		return rep
	}
	rep.Status, rep.Detail = ReplayNotReplayable, "decided from device state ("+rd.Cause+"), which receipts do not commit"
	return rep
}
