package capture

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const maxSymlinkHops = 40

var ErrNoPolicy = errors.New("no org policy is cached on this device, so a pre-tool event has nothing to decide")

type policyView struct {
	pin    policy.Pin
	active *policy.Active
	err    error
	cause  string
	scope  string
	cached bool
}

var (
	errCacheGone  = errors.New("this device held an org policy, and its cache is gone or no longer matches the pinned issuer")
	errPinGone    = errors.New("an org policy is cached, but its pin is missing from the keystore")
	errNoKeystore = errors.New("the keystore holding the policy pin is unavailable")
)

func loadPolicy(home, org string, ks keys.KeyStore, tool bool, now time.Time) policyView {
	cache, err := policy.NewCache(home, org)
	if err != nil {
		return policyView{err: err, cached: true}
	}
	st, ok, err := cache.State()
	if err != nil {
		return policyView{err: err, cached: true}
	}
	held := ok && st.Digest != ""
	confirmedNone := ok && st.Digest == ""
	if !tool {
		if !held {
			return policyView{}
		}
		active, err := cache.Load(org, now)
		return policyView{active: active, err: err, cached: true}
	}
	if ks == nil {
		if confirmedNone {
			return policyView{}
		}
		return policyView{err: errNoKeystore, cause: policy.CauseKeystore, cached: true}
	}
	pin, pinned, err := policy.LoadPin(ks, org)
	switch {
	case err != nil && !held && !pinned:
		return policyView{}
	case err != nil:
		return policyView{err: err, cached: true}
	case !held && !pinned:
		return policyView{}
	case !held:
		return policyView{err: errCacheGone, cause: policy.CauseCacheMissing, scope: pin.Scope, cached: true}
	case !pinned:
		return policyView{err: errPinGone, cause: policy.CausePinMissing, cached: true}
	}
	active, err := cache.Load(org, now)
	switch {
	case err != nil:
		return policyView{err: err, cause: policy.CauseCacheInvalid, scope: pin.Scope, cached: true}
	case active == nil:
		return policyView{err: errCacheGone, cause: policy.CauseCacheMissing, scope: pin.Scope, cached: true}
	case active.Policy.Credential.Issuer != pin.Issuer:
		return policyView{err: errCacheGone, cause: policy.CauseCacheInvalid, scope: pin.Scope, cached: true}
	}
	if err := pin.AdmitsStatus(active.Status); err != nil {
		return policyView{err: err, cause: policy.CauseCacheInvalid, scope: pin.Scope, cached: true}
	}
	if pin.RevokedIndex(active.Policy) {
		active.Unusable = policy.CauseRevoked
	}
	return policyView{pin: pin, active: active, scope: active.Policy.Subject().Scope, cached: true}
}

func (v policyView) covers(enrolledSession bool) bool {
	switch {
	case !v.cached:
		return false
	case enrolledSession:
		return true
	case v.active != nil:
		return v.active.Policy.Subject().EffectiveScope() == policy.ScopeAllSessions
	case errors.Is(v.err, errNoKeystore) || errors.Is(v.err, errPinGone):
		return true
	}
	return v.scope == policy.ScopeAllSessions || v.cause == ""
}

func (v policyView) decide(in policy.Input) policy.Decision {
	var sub *policy.Subject
	if v.active != nil {
		s := v.active.Policy.Subject()
		sub = &s
	}
	if d, ok := policy.ProtectedDecision(sub, in); ok {
		return d
	}
	switch {
	case v.err != nil || v.active == nil:
		cause := v.cause
		if cause == "" {
			cause = policy.CauseError
		}
		return policy.Unavailable(nil, cause)
	case v.active.Unusable != "":
		sub := v.active.Policy.Subject()
		return policy.Unavailable(&sub, v.active.Unusable)
	}
	return policy.Decide(v.active.Policy.Subject(), in)
}

func (v policyView) unavailable(cause string) policy.Decision {
	if v.active != nil {
		sub := v.active.Policy.Subject()
		return policy.Unavailable(&sub, cause)
	}
	return policy.Unavailable(nil, cause)
}

func (v policyView) ref() *receipt.PolicyRef {
	if v.active == nil {
		return nil
	}
	c := v.active.Policy.Credential
	return &receipt.PolicyRef{
		ID: c.ID, Digest: v.active.Policy.Digest, Version: c.CredentialSubject.Version,
		StatusListIndex: c.CredentialStatus.StatusListIndex, StatusCheckedAt: v.active.State.RefreshedAt,
		Issuer: c.Issuer, IssuerTrustedAt: v.pin.TrustedAt,
	}
}

func receiptDecision(d policy.Decision) *receipt.Decision {
	mode := policy.ModeDryRun
	if d.Enforced {
		mode = policy.ModeEnforce
	}
	return &receipt.Decision{Effect: d.Effect, Mode: mode, Tier: receipt.TierRule, Rule: d.Rule, Source: d.Source, Cause: d.Cause, Evaluator: policy.Evaluator}
}

func policyInput(cfg Config, ev event, checks []mandate.ActionInput, human string) policy.Input {
	fold := mandate.CaseFoldingFS()
	resolved := withResolvedPaths(checks)
	for i := range resolved {
		resolved[i].Fold = &fold
	}
	protect := cfg.Protect
	protect.Fold = fold
	protect.Resolved = nil
	for _, p := range protect.Paths(resolved) {
		if real := resolvePath(p, 0); real != p {
			if protect.Resolved == nil {
				protect.Resolved = map[string]string{}
			}
			protect.Resolved[p] = real
		}
	}
	in := policy.Input{Checks: resolved, Partial: ev.partial, Human: human, Mode: ev.mode, Protect: protect}
	if ev.agent != nil {
		in.AgentType = ev.agent.Type
	}
	return in
}

func withResolvedPaths(checks []mandate.ActionInput) []mandate.ActionInput {
	out := slices.Clone(checks)
	for _, c := range checks {
		for _, key := range []string{"file_path", "notebook_path", "path"} {
			p, ok := c.Input[key].(string)
			if !ok || p == "" {
				continue
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(c.Cwd, p)
			}
			r := c
			r.Input = maps.Clone(c.Input)
			r.Input[key] = resolvePath(p, 0)
			r.Cwd, r.ProjectDir, r.Home, r.UserDir = resolveDir(c.Cwd), resolveDir(c.ProjectDir), resolveDir(c.Home), resolveDir(c.UserDir)
			if r.Input[key] != filepath.Clean(p) || r.Cwd != c.Cwd || r.ProjectDir != c.ProjectDir || r.Home != c.Home || r.UserDir != c.UserDir {
				out = append(out, r)
			}
		}
	}
	return out
}

func resolveDir(dir string) string {
	if dir == "" {
		return ""
	}
	return resolvePath(dir, 0)
}

func resolvePath(p string, depth int) string {
	p = filepath.Clean(p)
	if depth > maxSymlinkHops {
		return p
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(p); err == nil {
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(p), target)
			}
			return resolvePath(target, depth+1)
		}
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p
	}
	return filepath.Join(resolvePath(parent, depth), filepath.Base(p))
}

func PolicyFallback(home, org string, ks keys.KeyStore, cause string, now time.Time) (policy.Decision, bool) {
	v := loadPolicy(home, org, ks, true, now)
	if !v.cached {
		return policy.Decision{}, false
	}
	return v.unavailable(cause), true
}
