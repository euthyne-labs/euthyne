package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
)

type policyStatusJSON struct {
	Policy      string   `json:"policy,omitempty"`
	Version     int      `json:"version,omitempty"`
	Digest      string   `json:"digest,omitempty"`
	Enforcement string   `json:"enforcement,omitempty"`
	Scope       string   `json:"scope,omitempty"`
	Gaps        []string `json:"gaps"`
}

var gapCauses = []string{policy.CauseCacheMissing, policy.CauseCacheInvalid, policy.CausePinMissing, policy.CauseKeystore, policy.CauseError}

func collectPolicyStatus(home, keystore string, cfg config.Config) *policyStatusJSON {
	st := &policyStatusJSON{Gaps: []string{}}
	cache, err := policy.NewCache(home, cfg.Org)
	if err != nil {
		return nil
	}
	ks, _ := (&globals{home: home, keystore: keystore}).keyStore()
	pinned := false
	if ks != nil {
		_, pinned, _ = policy.LoadPin(ks, cfg.Org)
	}
	active, err := cache.Load(cfg.Org, time.Now())
	switch {
	case err != nil:
		st.Gaps = append(st.Gaps, "the cached org policy does not verify ("+err.Error()+"): tool calls in enforcing agents are denied until euthyne policy show --refresh")
	case active == nil && pinned:
		st.Gaps = append(st.Gaps, "the org policy cache is missing while this device holds a policy pin: tool calls in enforcing agents are denied until euthyne policy show --refresh")
	case active == nil:
		return nil
	}
	if active != nil {
		sub := active.Policy.Subject()
		st.Policy, st.Version, st.Digest, st.Enforcement, st.Scope = sub.Policy, sub.Version, active.Policy.Digest, sub.Enforcement, sub.EffectiveScope()
		if active.Unusable != "" {
			st.Gaps = append(st.Gaps, "the cached org policy is not usable ("+active.Unusable+")")
		}
		if active.State.Issuer != "" && !pinned {
			st.Gaps = append(st.Gaps, "an org policy is cached but its pin is missing from the keystore: tool calls are denied")
		}
	}
	for _, spec := range agents {
		if _, ok := cfg.Agent(spec.harness); !spec.enforces() || !ok && spec.harness != harnessClaudeCode {
			continue
		}
		hooks := spec.userHooks(cfg)
		if hooks == nil {
			if st.Scope == policy.ScopeAllSessions {
				st.Gaps = append(st.Gaps, spec.label+": scope is all-sessions but its hooks are per repository, so sessions outside enrolled repositories are not decided")
			}
			for _, r := range cfg.Repos {
				if spec.harness == harnessClaudeCode && !claudeInRepos(config.Config{Repos: []config.Repo{r}}) {
					continue
				}
				if preToolHookMissing(spec, cfg, r.Root) {
					st.Gaps = append(st.Gaps, fmt.Sprintf("%s: the %s hook is missing or not fail-closed in %s", spec.label, spec.pre, spec.repoSettings(r.Root)))
				}
			}
		} else if preToolHookMissing(spec, cfg, "") {
			st.Gaps = append(st.Gaps, fmt.Sprintf("%s: the %s hook is missing or not fail-closed in %s", spec.label, spec.pre, hooks.Settings))
		}
	}
	if n, last := receiptGaps(home); n > 0 {
		st.Gaps = append(st.Gaps, fmt.Sprintf("%d %s flag a policy gap (hook missing, a tool call with no decision, or no usable policy), last at %s", n, plural(n, "receipt", "receipts"), last.UTC().Format(time.RFC3339)))
	}
	return st
}

func receiptGaps(home string) (int, time.Time) {
	sp := spool.Spool{Home: home}
	n, last := 0, time.Time{}
	count := func(payload []byte) {
		st, err := receipt.ParseStatement(payload)
		if err != nil {
			return
		}
		a := st.Predicate
		gap := slices.Contains(a.Notes, receipt.NotePolicyHookMissing) || slices.Contains(a.Notes, receipt.NotePolicyUndecided) ||
			a.Decision != nil && slices.Contains(gapCauses, a.Decision.Cause)
		if gap {
			n++
			if t := time.UnixMilli(a.Time); t.After(last) {
				last = t
			}
		}
	}
	if pending, err := sp.Pending(); err == nil {
		for _, e := range pending {
			if env, err := spool.ReadEnvelope(e.Path); err == nil {
				if payload, err := receipt.DecodePayload(env); err == nil {
					count(payload)
				}
			}
		}
	}
	if sent, err := sp.Sent(); err == nil {
		for _, e := range sent {
			if s, err := spool.ReadSent(e.Path); err == nil {
				if payload, err := receipt.DecodePayload(s.Envelope); err == nil {
					count(payload)
				}
			}
		}
	}
	return n, last
}

func printPolicyStatus(u ui, st *policyStatusJSON) {
	if st == nil {
		u.ok("No org policy: agents are recorded, nothing is decided or blocked")
		return
	}
	if st.Policy != "" {
		mode := "dry run, nothing is blocked"
		if st.Enforcement == policy.ModeEnforce {
			mode = "enforced: Claude Code enforced, Codex enforced but fails open on timeout, other agents record only"
		}
		u.ok("Org policy %s v%d %s · %s · scope %s", st.Policy, st.Version, u.proof(short(st.Digest)), mode, st.Scope)
	}
	for _, g := range st.Gaps {
		u.warn("Policy gap: %s", g)
	}
}
