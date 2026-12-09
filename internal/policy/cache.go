package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

const (
	policyFile = "policy.json"
	statusFile = "status.json"
	stateFile  = "state.json"
	CauseEarly = "not_yet_valid"
	clockSkew  = 5 * time.Minute
)

var ErrRollback = errors.New("refusing a policy or status list older than the one held")

type Cache struct {
	Dir string
}

type State struct {
	Org             string `json:"org"`
	Issuer          string `json:"issuer"`
	Policy          string `json:"policy"`
	Version         int    `json:"version"`
	Digest          string `json:"digest"`
	Enforcement     string `json:"enforcement"`
	OnUndecidable   string `json:"on_undecidable"`
	RefreshedAt     string `json:"refreshed_at"`
	CheckedAt       string `json:"checked_at,omitempty"`
	StatusValidFrom string `json:"status_valid_from"`
	PolicyValidFrom string `json:"policy_valid_from"`
	StatusIndex     int    `json:"status_index"`
}

type Active struct {
	Policy   Signed
	Status   SignedStatus
	State    State
	Unusable string
}

func NewCache(home, org string) (Cache, error) {
	if !validName(org) {
		return Cache{}, fmt.Errorf("org %q is not a safe directory name", org)
	}
	return Cache{Dir: filepath.Join(home, "policy", org)}, nil
}

func (c Cache) State() (State, bool, error) {
	var st State
	raw, err := os.ReadFile(filepath.Join(c.Dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, fmt.Errorf("read policy state: %w", err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, true, fmt.Errorf("decode policy state: %w", err)
	}
	return st, true, nil
}

func (c Cache) Exists() bool {
	_, err := os.Stat(filepath.Join(c.Dir, stateFile))
	return err == nil
}

func (c Cache) Load(org string, now time.Time) (*Active, error) {
	st, ok, err := c.State()
	if err != nil {
		return nil, err
	}
	if !ok || st.Digest == "" {
		return nil, nil
	}
	praw, err := os.ReadFile(filepath.Join(c.Dir, policyFile))
	if err != nil {
		return nil, fmt.Errorf("read cached policy: %w", err)
	}
	sraw, err := os.ReadFile(filepath.Join(c.Dir, statusFile))
	if err != nil {
		return nil, fmt.Errorf("read cached status list: %w", err)
	}
	p, err := Parse(praw)
	if err != nil {
		return nil, err
	}
	s, err := ParseStatus(sraw)
	if err != nil {
		return nil, err
	}
	switch {
	case p.Credential.Org() != org || st.Org != org:
		return nil, fmt.Errorf("cached policy is for org %s, not %s", p.Credential.Org(), org)
	case p.Credential.Issuer != st.Issuer:
		return nil, fmt.Errorf("cached policy issuer %s is not the pinned issuer %s", p.Credential.Issuer, st.Issuer)
	case p.Digest != st.Digest:
		return nil, errors.New("cached policy is not the one the state names")
	}
	if err := s.Covers(p); err != nil {
		return nil, err
	}
	a := &Active{Policy: p, Status: s, State: st}
	a.Unusable = a.usable(now)
	return a, nil
}

func (a *Active) usable(now time.Time) string {
	sub := a.Policy.Subject()
	idx, _ := strconv.Atoi(a.Policy.Credential.CredentialStatus.StatusListIndex)
	if a.Status.Revoked(idx) {
		return CauseRevoked
	}
	from, until, err := a.Policy.Credential.Validity()
	if err != nil {
		return CauseMalformed
	}
	grace := time.Duration(sub.GraceSeconds) * time.Second
	if now.Add(clockSkew).Before(from) {
		return CauseEarly
	}
	if now.After(until.Add(grace)) {
		return CauseExpired
	}
	refreshed, err := time.Parse(time.RFC3339, a.State.RefreshedAt)
	if err != nil || now.After(refreshed.Add(time.Duration(sub.RefreshSeconds)*time.Second+grace)) {
		return CauseStale
	}
	return ""
}

func (c Cache) Store(org string, p Signed, s SignedStatus, now time.Time) error {
	if p.Credential.Org() != org {
		return fmt.Errorf("policy is for org %s, this device belongs to %s", p.Credential.Org(), org)
	}
	if err := s.Covers(p); err != nil {
		return err
	}
	st, ok, err := c.State()
	if err != nil {
		return err
	}
	if ok && st.Issuer != "" && st.Issuer != p.Credential.Issuer {
		return fmt.Errorf("policy issuer %s is not the issuer pinned on this device, %s: run euthyne policy show to compare", p.Credential.Issuer, st.Issuer)
	}
	if ok && st.Digest != "" {
		if err := c.checkRollback(st, p, s); err != nil {
			return err
		}
	}
	if err := fsutil.EnsurePrivateDir(c.Dir); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(c.Dir, policyFile), p.Raw, 0o600); err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(c.Dir, statusFile), s.Raw, 0o600); err != nil {
		return err
	}
	sub := p.Subject()
	index, _ := strconv.Atoi(p.Credential.CredentialStatus.StatusListIndex)
	stamp := now.UTC().Format(time.RFC3339)
	return c.writeState(State{
		Org: org, Issuer: p.Credential.Issuer, Policy: sub.Policy, Version: sub.Version, Digest: p.Digest,
		Enforcement: sub.Enforcement, OnUndecidable: sub.OnUndecidable, RefreshedAt: stamp, CheckedAt: stamp,
		StatusValidFrom: s.List.ValidFrom, PolicyValidFrom: p.Credential.ValidFrom, StatusIndex: index,
	})
}

func (c Cache) checkRollback(st State, p Signed, s SignedStatus) error {
	cachedFrom, err := time.Parse(time.RFC3339, st.StatusValidFrom)
	if err == nil && s.ValidFrom().Before(cachedFrom) {
		return fmt.Errorf("%w: status list from %s over cached %s", ErrRollback, s.List.ValidFrom, st.StatusValidFrom)
	}
	if raw, err := os.ReadFile(filepath.Join(c.Dir, statusFile)); err == nil {
		if cached, err := ParseStatus(raw); err == nil {
			for _, i := range cached.RevokedIndexes() {
				if !s.Revoked(i) {
					return fmt.Errorf("%w: the cached status list revokes index %d and revocation is final", ErrRollback, i)
				}
			}
		}
	}
	if p.Digest == st.Digest {
		return nil
	}
	if raw, err := os.ReadFile(filepath.Join(c.Dir, policyFile)); err == nil {
		if cached, err := Parse(raw); err == nil && cached.Digest == st.Digest {
			return Supersedes(cached, p, s)
		}
	}
	from, _, err := p.Credential.Validity()
	if err != nil {
		return err
	}
	idx, _ := strconv.Atoi(p.Credential.CredentialStatus.StatusListIndex)
	cachedPolicyFrom, ferr := time.Parse(time.RFC3339, st.PolicyValidFrom)
	if ferr != nil || !from.After(cachedPolicyFrom) || idx <= st.StatusIndex {
		return fmt.Errorf("%w: the cached policy cannot be read, and this one is not provably newer", ErrRollback)
	}
	return nil
}

func (c Cache) MarkChecked(now time.Time) error {
	st, ok, err := c.State()
	if err != nil || !ok {
		return err
	}
	st.CheckedAt = now.UTC().Format(time.RFC3339)
	return c.writeState(st)
}

func (c Cache) writeState(st State) error {
	if err := fsutil.EnsurePrivateDir(c.Dir); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(c.Dir, stateFile), raw, 0o600)
}

func (c Cache) Due(now time.Time) bool {
	st, ok, err := c.State()
	if err != nil || !ok {
		return true
	}
	checked, err := time.Parse(time.RFC3339, st.CheckedAt)
	if err != nil {
		return true
	}
	refresh := DefaultRefresh
	if raw, err := os.ReadFile(filepath.Join(c.Dir, policyFile)); err == nil {
		if p, err := Parse(raw); err == nil {
			refresh = time.Duration(p.Subject().RefreshSeconds) * time.Second
		}
	}
	return !now.Before(checked.Add(refresh))
}

func (c Cache) Forget(org string) error {
	return c.writeState(State{Org: org})
}

func (c Cache) NoteNone(org string, now time.Time) error {
	st, ok, err := c.State()
	if err != nil {
		return err
	}
	if !ok {
		st = State{Org: org}
	}
	st.CheckedAt = now.UTC().Format(time.RFC3339)
	return c.writeState(st)
}
