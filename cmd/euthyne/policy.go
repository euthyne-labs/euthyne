package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/euthyne-labs/euthyne/internal/apiclient"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/spf13/cobra"
)

const (
	defaultValidDays = 90
	maxValidDays     = 366
	recentDecisions  = 10
)

type policySource struct {
	Policy         string         `json:"policy"`
	Enforcement    string         `json:"enforcement,omitempty"`
	Scope          string         `json:"scope,omitempty"`
	OnUndecidable  string         `json:"onUndecidable,omitempty"`
	DefaultEffect  string         `json:"defaultEffect,omitempty"`
	RefreshSeconds int            `json:"refreshSeconds,omitempty"`
	GraceSeconds   *int           `json:"graceSeconds,omitempty"`
	ValidDays      int            `json:"validDays,omitempty"`
	Rules          []policy.Rule  `json:"rules"`
	Grants         []policy.Grant `json:"grants,omitempty"`
}

func newPolicyCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Create, publish and inspect your org's signed agent policy",
		Long: `An org policy is a W3C verifiable credential signed with the org key, which stays on the admin's machine. Each device caches the signed policy, checks its revocation status list on refresh, and decides every Claude Code, Codex, Cursor, Copilot CLI, Gemini CLI, Grok Build and Hermes tool call locally, offline, before it runs. A policy starts in dry run: decisions are signed into receipts and nothing is blocked. Set "enforcement": "enforce" to block. A blocked agent is told the rule id and its reason, never the policy.

Admins: euthyne policy key, then euthyne policy publish policy.json, and euthyne policy revoke to withdraw a version.
Everyone: euthyne policy show for the policy in force on this machine and its recent decisions. The device pins the org key on its first fetch and refuses any other until you run euthyne policy trust.`,
	}
	cmd.AddCommand(newPolicyKeyCmd(g), newPolicyPublishCmd(g), newPolicyRevokeCmd(g), newPolicyShowCmd(g), newPolicyTrustCmd(g))
	return cmd
}

func newPolicyKeyCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "key",
		Short: "Create the org key on this machine, or print it",
		Long:  "Creates the org's Ed25519 policy key in this machine's keychain (or --keystore) and prints its did:key. Only an org admin needs it. Euthyne never sees the private key; losing it means publishing under a new key, which devices refuse until they are reset.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := g.keyStore()
			if err != nil {
				return err
			}
			priv, created, err := keys.LoadOrCreateOrgKey(store, rand.Reader)
			if err != nil {
				return fmt.Errorf("org key: %w", err)
			}
			u := newUI(cmd.OutOrStdout())
			did := mandate.DIDKey(priv.Public().(ed25519.PublicKey))
			if created {
				u.ok("Created the org key %s", u.proof(did))
			} else {
				u.ok("Org key %s", u.proof(did))
			}
			return nil
		},
	}
}

type policyClient struct {
	keys   keys.KeyStore
	home   string
	cfg    config.Config
	server string
	client apiclient.Client
}

func (g *globals) policyClient(server string) (policyClient, error) {
	home, err := g.stateDir()
	if err != nil {
		return policyClient{}, err
	}
	cfg, err := config.Load(home)
	if err != nil {
		return policyClient{}, err
	}
	if cfg.Device == "" {
		return policyClient{}, errors.New("this device is not enrolled: run euthyne init or euthyne login")
	}
	server = resolveServer(server, cfg)
	if err := config.CheckServer(server); err != nil {
		return policyClient{}, err
	}
	store, err := g.keyStore()
	if err != nil {
		return policyClient{}, err
	}
	token, err := store.Get(deviceTokenName)
	if err != nil {
		return policyClient{}, fmt.Errorf("device token: %w", err)
	}
	return policyClient{keys: store, home: home, cfg: cfg, server: server, client: apiclient.Client{BaseURL: server, HTTP: httpClient(), DeviceToken: string(token)}}, nil
}

func (pc policyClient) current(ctx context.Context, issuer string) (*policy.Signed, *policy.SignedStatus, error) {
	b, found, err := pc.client.Policy(ctx)
	if err != nil || !found {
		return nil, nil, err
	}
	p, err := policy.Parse(b.Credential)
	if err != nil {
		return nil, nil, fmt.Errorf("policy on the server: %w", err)
	}
	st, err := policy.ParseStatus(b.StatusList)
	if err != nil {
		return nil, nil, fmt.Errorf("status list on the server: %w", err)
	}
	if issuer != "" && p.Credential.Issuer != issuer {
		return nil, nil, fmt.Errorf("the org policy on the server is signed by %s, not this machine's org key %s", p.Credential.Issuer, issuer)
	}
	return &p, &st, nil
}

func (pc policyClient) publish(ctx context.Context, p *policy.Signed, st policy.SignedStatus) (apiclient.PolicyPublished, error) {
	b := apiclient.PolicyBundle{StatusList: st.Raw}
	if p != nil {
		b.Credential = p.Raw
	}
	res, err := pc.client.PublishPolicy(ctx, b)
	if err != nil {
		return res, err
	}
	_, err = refreshPolicy(ctx, pc.client, pc.keys, pc.home, pc.cfg.Org, time.Now(), true)
	return res, err
}

func orgKey(g *globals) (ed25519.PrivateKey, string, error) {
	store, err := g.keyStore()
	if err != nil {
		return nil, "", err
	}
	priv, err := keys.LoadOrgKey(store)
	if errors.Is(err, keys.ErrNotFound) {
		return nil, "", errors.New("no org key on this machine: run euthyne policy key on the admin's machine")
	}
	if err != nil {
		return nil, "", fmt.Errorf("org key: %w", err)
	}
	return priv, mandate.DIDKey(priv.Public().(ed25519.PublicKey)), nil
}

func newPolicyPublishCmd(g *globals) *cobra.Command {
	var server, out string
	cmd := &cobra.Command{
		Use:   "publish <policy.json>",
		Short: "Sign a policy with the org key and publish it as the org's next version",
		Long: `Reads a policy file, signs it with the org key as the next version of the org policy (previous = the digest of the version on the server), re-signs the revocation status list, and uploads both. The server logs the credential before any device can fetch it. Example policy.json:

  {
    "policy": "default",
    "enforcement": "dry_run",
    "onUndecidable": "deny",
    "defaultEffect": "allow",
    "rules": [
      {"id": "no-push", "effect": "deny", "match": "Bash(git push:*)", "reason": "Pushes go through CI"},
      {"id": "env-files", "effect": "deny", "match": "Read(./.env)", "reason": "Secrets stay out of agent context"},
      {"id": "prod-db", "effect": "ask", "match": "mcp__prod-db", "reason": "Production data needs a human"}
    ],
    "grants": [
      {"id": "contractors", "kind": "team", "members": ["github:jdoe"], "defaultEffect": "ask", "rules": []},
      {"id": "reviewer-agent", "kind": "subagent", "agentTypes": ["code-reviewer"], "rules": [{"id": "reviewer-no-edit", "effect": "deny", "match": "Edit", "reason": "Reviewers do not edit"}]}
    ]
  }

enforcement is dry_run (default, decisions recorded, nothing blocked) or enforce. scope is enrolled-repos (default: only sessions in enrolled repositories are decided) or all-sessions (sessions anywhere on an enrolled device are decided, where the hooks are installed for every project; receipts are still only signed in enrolled repositories). Every policy also carries built-in rules no author can remove: agents cannot read or change Euthyne's state, keys and policy cache, cannot change their own hook settings, and can only run read-only euthyne commands. onUndecidable (default deny) applies when an action can't be evaluated or the cached policy is too old. defaultEffect (default allow) applies to actions no rule matches. Rules use Claude Code's Tool(pattern) syntax for every agent, plus Mode(bypassPermissions) to ask or deny by permission mode. Grants narrow the policy for a team, a person or a subagent type, and can never widen it.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			src, err := readPolicySource(args[0])
			if err != nil {
				return err
			}
			priv, did, err := orgKey(g)
			if err != nil {
				return err
			}
			pc, err := g.policyClient(server)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			prior, priorStatus, err := pc.current(ctx, did)
			if err != nil {
				return err
			}
			now := time.Now().UTC().Truncate(time.Second)
			signed, status, err := signPolicy(src, priv, did, pc.cfg.Org, apiclient.StatusListURL(pc.server, pc.cfg.Org), prior, priorStatus, now)
			if err != nil {
				return err
			}
			if out != "" {
				if err := fsutil.WriteFileAtomic(out, signed.Raw, 0o644); err != nil {
					return err
				}
			}
			res, err := pc.publish(ctx, &signed, status)
			if err != nil {
				return err
			}
			u := newUI(cmd.OutOrStdout())
			sub := signed.Subject()
			u.ok("Published policy %s v%d, %s, logged at index %d", sub.Policy, sub.Version, u.proof(short(res.Digest)), res.LogIndex)
			if sub.Enforcement == policy.ModeDryRun {
				u.println(u.muted("  Dry run: devices sign every decision into receipts and block nothing. Set \"enforcement\": \"enforce\" and publish again to block."))
			} else {
				u.println(u.muted("  Enforced: devices block denied actions in Claude Code, Codex, Cursor, Copilot CLI, Gemini CLI, Grok Build and Hermes once they refresh, within " + (time.Duration(sub.RefreshSeconds) * time.Second).String() + "."))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Euthyne API base URL (env EUTHYNE_SERVER, default the enrolled server)")
	cmd.Flags().StringVar(&out, "out", "", "also write the signed credential to this file")
	return cmd
}

func after(t time.Time, stamp string) time.Time {
	prev, err := time.Parse(time.RFC3339, stamp)
	if err != nil || t.After(prev) {
		return t
	}
	return prev.Add(time.Second)
}

func newPolicyTrustCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "trust <did:key>",
		Short: "Accept a new org key for the org policy on this machine",
		Long:  "This device pins the org key that signed the first policy it fetched and refuses policies signed by any other key. Trusting the same key again keeps its revocations and newest status list; trusting another key starts afresh for that key. Receipts name the trusted key and when you trusted it. After an admin moves to a new org key, run this with the did:key they give you, out of band. Until the next refresh, agent tool calls are denied.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := mandate.ParseDIDKey(args[0]); err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			cfg, err := config.Load(home)
			if err != nil {
				return err
			}
			store, err := g.keyStore()
			if err != nil {
				return err
			}
			cache, err := policy.NewCache(home, cfg.Org)
			if err != nil {
				return err
			}
			old, _, err := policy.LoadPin(store, cfg.Org)
			if err != nil {
				return err
			}
			if err := policy.SavePin(store, old.Retrust(cfg.Org, args[0], time.Now())); err != nil {
				return err
			}
			if err := cache.Forget(cfg.Org); err != nil {
				return err
			}
			newUI(cmd.OutOrStdout()).ok("Org policies signed by %s are trusted on this machine; run euthyne policy show --refresh", args[0])
			return nil
		},
	}
}

func readPolicySource(path string) (policySource, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return policySource{}, err
	}
	var src policySource
	if err := jsonv2.Unmarshal(raw, &src, jsonv2.RejectUnknownMembers(true)); err != nil {
		return policySource{}, fmt.Errorf("%s: %w", path, err)
	}
	if src.Enforcement == "" {
		src.Enforcement = policy.ModeDryRun
	}
	if src.OnUndecidable == "" {
		src.OnUndecidable = policy.EffectDeny
	}
	if src.DefaultEffect == "" {
		src.DefaultEffect = policy.EffectAllow
	}
	if src.RefreshSeconds == 0 {
		src.RefreshSeconds = int(policy.DefaultRefresh / time.Second)
	}
	if src.GraceSeconds == nil {
		grace := int(policy.DefaultGrace / time.Second)
		src.GraceSeconds = &grace
	}
	if src.ValidDays == 0 {
		src.ValidDays = defaultValidDays
	}
	if src.ValidDays < 1 || src.ValidDays > maxValidDays {
		return policySource{}, fmt.Errorf("%s: validDays is not between 1 and %d", path, maxValidDays)
	}
	if src.Rules == nil {
		src.Rules = []policy.Rule{}
	}
	return src, nil
}

func signPolicy(src policySource, priv ed25519.PrivateKey, did, org, statusURL string, prior *policy.Signed, priorStatus *policy.SignedStatus, now time.Time) (policy.Signed, policy.SignedStatus, error) {
	version, index := 1, 1
	var previous *string
	var revoked []int
	if prior != nil {
		now = after(now, prior.Credential.ValidFrom)
		now = after(now, priorStatus.List.ValidFrom)
		idx, err := strconv.Atoi(prior.Credential.CredentialStatus.StatusListIndex)
		if err != nil {
			return policy.Signed{}, policy.SignedStatus{}, err
		}
		index = idx + 1
		if prior.Subject().Policy == src.Policy {
			version = prior.Subject().Version + 1
			digest := prior.Digest
			previous = &digest
		}
		revoked = append(priorStatus.RevokedIndexes(), idx)
	}
	if index >= policy.StatusListBits {
		return policy.Signed{}, policy.SignedStatus{}, errors.New("the org's status list is full")
	}
	list, err := policy.NewStatusList(statusURL, did, revoked, now)
	if err != nil {
		return policy.Signed{}, policy.SignedStatus{}, err
	}
	status, err := policy.SignStatus(list, priv, now)
	if err != nil {
		return policy.Signed{}, policy.SignedStatus{}, err
	}
	idx := strconv.Itoa(index)
	c := policy.Credential{
		Context:    []string{mandate.ContextVC, policy.ContextPolicy},
		Type:       []string{"VerifiableCredential", policy.CredentialType},
		ID:         policy.ID(src.Policy, version),
		Issuer:     did,
		ValidFrom:  now.Format(time.RFC3339),
		ValidUntil: now.AddDate(0, 0, src.ValidDays).Format(time.RFC3339),
		CredentialStatus: policy.StatusEntry{
			ID: statusURL + "#" + idx, Type: policy.StatusEntryType, StatusPurpose: policy.PurposeRevoke,
			StatusListIndex: idx, StatusListCredential: statusURL,
		},
		CredentialSubject: policy.Subject{
			ID: policy.OrgPrefix + org, Policy: src.Policy, Version: version, Previous: previous,
			Language: policy.Language, Enforcement: src.Enforcement, Scope: src.Scope, OnUndecidable: src.OnUndecidable,
			DefaultEffect: src.DefaultEffect, RefreshSeconds: src.RefreshSeconds, GraceSeconds: *src.GraceSeconds,
			Rules: src.Rules, Grants: src.Grants,
		},
	}
	signed, err := policy.Sign(c, priv, now)
	if err != nil {
		return policy.Signed{}, policy.SignedStatus{}, err
	}
	return signed, status, nil
}

func newPolicyRevokeCmd(g *globals) *cobra.Command {
	var server string
	var index int
	cmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke the org policy version in force (or --index) through the status list",
		Long:  "Sets the version's bit in the org's Bitstring Status List, signs the list with the org key and publishes it. Revocation is final. Devices see it on their next refresh; a device whose policy in force is revoked denies every tool call in Claude Code, Codex, Cursor, Copilot CLI, Gemini CLI, Grok Build and Hermes until a new version is published, whatever the policy said about undecidable actions.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			priv, did, err := orgKey(g)
			if err != nil {
				return err
			}
			pc, err := g.policyClient(server)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			prior, priorStatus, err := pc.current(ctx, did)
			if err != nil {
				return err
			}
			if prior == nil {
				return errors.New("the org has no policy to revoke")
			}
			current, _ := strconv.Atoi(prior.Credential.CredentialStatus.StatusListIndex)
			if index == 0 {
				index = current
			}
			revoked := priorStatus.RevokedIndexes()
			if slices.Contains(revoked, index) {
				return fmt.Errorf("status index %d is already revoked", index)
			}
			at := time.Now().UTC().Truncate(time.Second)
			if !at.After(priorStatus.ValidFrom()) {
				at = priorStatus.ValidFrom()
			}
			list, err := policy.NewStatusList(priorStatus.List.ID, did, append(revoked, index), at)
			if err != nil {
				return err
			}
			status, err := policy.SignStatus(list, priv, at)
			if err != nil {
				return err
			}
			if _, err := pc.publish(ctx, nil, status); err != nil {
				return err
			}
			u := newUI(cmd.OutOrStdout())
			u.ok("Revoked status index %d", index)
			if index == current {
				u.warn("That is the version in force: devices deny every agent tool call once they refresh, until you publish a new version")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Euthyne API base URL (env EUTHYNE_SERVER, default the enrolled server)")
	cmd.Flags().IntVar(&index, "index", 0, "status list index to revoke (default the version in force)")
	return cmd
}

func newPolicyShowCmd(g *globals) *cobra.Command {
	var server string
	var refresh bool
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Print the org policy cached on this machine and its recent decisions",
		Long:  "Prints the org policy this machine decides with: its version, digest, issuer pinned on first fetch, mode and freshness, its rules, then the latest decisions it signed into receipts here, with dry-run ones marked as would-block. --refresh fetches the policy and its status list first, which euthyne sync also does in the background.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			cfg, err := config.Load(home)
			if err != nil {
				return err
			}
			u := newUI(cmd.OutOrStdout())
			if refresh {
				pc, err := g.policyClient(server)
				if err != nil {
					return err
				}
				if _, err := refreshPolicy(cmd.Context(), pc.client, pc.keys, home, cfg.Org, time.Now(), true); err != nil {
					return err
				}
			}
			cache, err := policy.NewCache(home, cfg.Org)
			if err != nil {
				return err
			}
			active, err := cache.Load(cfg.Org, time.Now())
			if err != nil {
				u.fail("The cached org policy does not verify: %v", err)
				u.println(u.muted("  Tool calls are denied until euthyne policy show --refresh fetches a good one."))
				return nil
			}
			if active == nil {
				u.println("No org policy on this machine: agents are recorded, nothing is decided or blocked.")
				return nil
			}
			printPolicy(u, active)
			printDecisions(u, home)
			return nil
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Euthyne API base URL (env EUTHYNE_SERVER, default the enrolled server)")
	cmd.Flags().BoolVar(&refresh, "refresh", false, "fetch the policy and its status list from the server first")
	return cmd
}

func printPolicy(u ui, a *policy.Active) {
	s := a.Policy.Subject()
	mode := "dry run, nothing is blocked"
	if s.Enforcement == policy.ModeEnforce {
		mode = "enforced for Claude Code, Codex, Cursor, Copilot CLI, Gemini CLI, Grok Build and Hermes"
	}
	u.ok("Org policy %s v%d %s · %s", s.Policy, s.Version, u.proof(short(a.Policy.Digest)), mode)
	u.println(u.muted("  issuer " + a.Policy.Credential.Issuer + " · refreshed " + a.State.RefreshedAt + " · valid until " + a.Policy.Credential.ValidUntil))
	if a.Unusable != "" {
		effect := s.OnUndecidable
		if a.Unusable == policy.CauseRevoked {
			effect = policy.EffectDeny
		}
		u.warn("Not usable (%s): every tool call is decided %s", a.Unusable, effect)
	}
	u.println(fmt.Sprintf("  default %s · undecidable %s · scope %s", s.DefaultEffect, s.OnUndecidable, s.EffectiveScope()))
	u.println(u.muted("  built-in: agents cannot touch Euthyne's state or their hook settings, or run admin euthyne commands"))
	for _, r := range s.Rules {
		u.println(fmt.Sprintf("  %-5s %-20s %s", r.Effect, r.ID, r.Match))
	}
	for _, gr := range s.Grants {
		u.println(fmt.Sprintf("  grant %s (%s) · %d rules", gr.ID, gr.Kind, len(gr.Rules)))
	}
}

type decisionLine struct {
	at       time.Time
	harness  string
	tool     string
	decision receipt.Decision
}

func printDecisions(u ui, home string) {
	sp := spool.Spool{Home: home}
	var lines []decisionLine
	add := func(entries []spool.Entry, sent bool) {
		for _, e := range entries {
			var payload []byte
			if sent {
				s, err := spool.ReadSent(e.Path)
				if err != nil {
					continue
				}
				payload, err = receipt.DecodePayload(s.Envelope)
				if err != nil {
					continue
				}
			} else {
				env, err := spool.ReadEnvelope(e.Path)
				if err != nil {
					continue
				}
				if payload, err = receipt.DecodePayload(env); err != nil {
					continue
				}
			}
			st, err := receipt.ParseStatement(payload)
			if err != nil || st.Predicate.Decision == nil || st.Predicate.Tool == nil || st.Predicate.EventType != "tool.pre" {
				continue
			}
			lines = append(lines, decisionLine{time.UnixMilli(st.Predicate.Time), st.Predicate.Harness.Name, st.Predicate.Tool.Name, *st.Predicate.Decision})
		}
	}
	if pending, err := sp.Pending(); err == nil {
		add(pending, false)
	}
	if sent, err := sp.Sent(); err == nil {
		add(sent, true)
	}
	slices.SortFunc(lines, func(a, b decisionLine) int { return b.at.Compare(a.at) })
	u.println("")
	if len(lines) == 0 {
		u.println(u.muted("No decisions signed on this machine yet."))
		return
	}
	u.println(fmt.Sprintf("Latest decisions on this machine (%d):", min(len(lines), recentDecisions)))
	for _, l := range lines[:min(len(lines), recentDecisions)] {
		verdict := l.decision.Effect
		switch {
		case l.decision.Effect == policy.EffectAllow:
			verdict = "allowed"
		case l.decision.Mode == policy.ModeDryRun:
			verdict = "would " + l.decision.Effect
		case l.decision.Effect == policy.EffectDeny:
			verdict = "blocked"
		case l.decision.Effect == policy.EffectAsk:
			verdict = "asked"
		}
		u.println(fmt.Sprintf("  %s %-11s %-12s %-13s rule %s", l.at.UTC().Format("2006-01-02 15:04:05"), l.harness, l.tool, verdict, l.decision.Rule))
	}
}

func refreshPolicy(ctx context.Context, client apiclient.Client, ks keys.KeyStore, home, org string, now time.Time, force bool) (bool, error) {
	cache, err := policy.NewCache(home, org)
	if err != nil {
		return false, err
	}
	if !force && !cache.Due(now) {
		return false, nil
	}
	b, found, err := client.Policy(ctx)
	if err != nil {
		return false, err
	}
	if !found {
		return false, cache.NoteNone(org, now)
	}
	p, err := policy.Parse(b.Credential)
	if err != nil {
		return false, fmt.Errorf("org policy from the server: %w", err)
	}
	st, err := policy.ParseStatus(b.StatusList)
	if err != nil {
		return false, fmt.Errorf("org policy status list from the server: %w", err)
	}
	pin, pinned, err := policy.LoadPin(ks, org)
	if err != nil {
		return false, err
	}
	if err := policy.NotFuture(p, st, now); err != nil {
		return false, err
	}
	if pinned {
		if err := pin.AdmitsStatus(st); err != nil {
			return false, err
		}
		if err := pin.Admits(p); err != nil {
			return false, err
		}
	}
	before, _, _ := cache.State()
	if err := cache.Store(org, p, st, now); err != nil {
		return false, err
	}
	next, err := pin.Next(p, st)
	if err != nil {
		return false, err
	}
	if !pinned || !pin.Same(next) {
		if err := policy.SavePin(ks, next); err != nil {
			return false, fmt.Errorf("pin the org policy: %w", err)
		}
	}
	return before.Digest != p.Digest || before.StatusValidFrom != st.List.ValidFrom, nil
}
