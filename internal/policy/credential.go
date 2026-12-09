package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/jcs"
	"github.com/euthyne-labs/euthyne/internal/mandate"
)

const (
	ContextPolicy   = "https://euthyne.com/ns/policy/v1"
	CredentialType  = "EuthyneOrgPolicy"
	IDPrefix        = "urn:euthyne:policy:"
	OrgPrefix       = "urn:euthyne:org:"
	Language        = "euthyne-rules/1"
	Evaluator       = "euthyne-rules/1"
	StatusEntryType = "BitstringStatusListEntry"
	PurposeRevoke   = "revocation"
	MaxBytes        = 256 << 10
	MaxRules        = 512
	MaxVersion      = 1 << 31

	EffectAllow    = "allow"
	EffectAsk      = "ask"
	EffectDeny     = "deny"
	effectClassify = "classify"

	ModeDryRun  = "dry_run"
	ModeEnforce = "enforce"

	KindTeam     = "team"
	KindPerson   = "person"
	KindSubagent = "subagent"

	DefaultRefresh = 15 * time.Minute
	DefaultGrace   = 24 * time.Hour
)

var (
	idPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	humanPattern = regexp.MustCompile(`^[a-z]+:[A-Za-z0-9._-]{1,64}$`)
	agentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	severity     = map[string]int{EffectAllow: 0, EffectAsk: 1, EffectDeny: 2}
	knownTools   = []string{"Bash", "PowerShell", "Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "NotebookRead", "Grep", "Glob", "LS", "WebFetch", "WebSearch", "Agent", "Task", "Mode", "TodoWrite"}
)

type Credential struct {
	Context           []string       `json:"@context"`
	Type              []string       `json:"type"`
	ID                string         `json:"id"`
	Issuer            string         `json:"issuer"`
	ValidFrom         string         `json:"validFrom"`
	ValidUntil        string         `json:"validUntil"`
	CredentialStatus  StatusEntry    `json:"credentialStatus"`
	CredentialSubject Subject        `json:"credentialSubject"`
	Proof             *mandate.Proof `json:"proof,omitempty"`
}

type StatusEntry struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	StatusPurpose        string `json:"statusPurpose"`
	StatusListIndex      string `json:"statusListIndex"`
	StatusListCredential string `json:"statusListCredential"`
}

type Subject struct {
	ID             string  `json:"id"`
	Policy         string  `json:"policy"`
	Version        int     `json:"version"`
	Previous       *string `json:"previous"`
	Language       string  `json:"policyLanguage"`
	Enforcement    string  `json:"enforcement"`
	Scope          string  `json:"scope,omitempty"`
	OnUndecidable  string  `json:"onUndecidable"`
	DefaultEffect  string  `json:"defaultEffect"`
	RefreshSeconds int     `json:"refreshSeconds"`
	GraceSeconds   int     `json:"graceSeconds"`
	Rules          []Rule  `json:"rules"`
	Grants         []Grant `json:"grants,omitempty"`
}

type Rule struct {
	ID     string `json:"id"`
	Effect string `json:"effect"`
	Match  string `json:"match"`
	Reason string `json:"reason,omitempty"`
}

type Grant struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind"`
	Members       []string `json:"members,omitempty"`
	AgentTypes    []string `json:"agentTypes,omitempty"`
	OnUndecidable string   `json:"onUndecidable,omitempty"`
	DefaultEffect string   `json:"defaultEffect,omitempty"`
	Rules         []Rule   `json:"rules"`
}

type Signed struct {
	Credential Credential
	Raw        []byte
	Digest     string
	Issuer     ed25519.PublicKey
}

func (s Signed) Subject() Subject { return s.Credential.CredentialSubject }

func (s Signed) Ref() string { return s.Credential.ID }

func Sign(c Credential, priv ed25519.PrivateKey, created time.Time) (Signed, error) {
	pub := priv.Public().(ed25519.PublicKey)
	if c.Issuer != mandate.DIDKey(pub) {
		return Signed{}, fmt.Errorf("policy issuer %s is not the signing key %s", c.Issuer, mandate.DIDKey(pub))
	}
	c.Proof = nil
	if err := c.validate(pub); err != nil {
		return Signed{}, err
	}
	raw, err := signJSON(c, priv, created)
	if err != nil {
		return Signed{}, err
	}
	return Parse(raw)
}

func Parse(raw []byte) (Signed, error) {
	if len(raw) > MaxBytes {
		return Signed{}, fmt.Errorf("policy credential exceeds %d bytes", MaxBytes)
	}
	pub, canonicalRaw, err := verifyJSON(raw)
	if err != nil {
		return Signed{}, fmt.Errorf("policy credential: %w", err)
	}
	var c Credential
	if err := jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Signed{}, fmt.Errorf("decode policy credential: %w", err)
	}
	if err := c.validate(pub); err != nil {
		return Signed{}, err
	}
	sum := sha256.Sum256(canonicalRaw)
	return Signed{Credential: c, Raw: canonicalRaw, Digest: hex.EncodeToString(sum[:]), Issuer: pub}, nil
}

func (c Credential) Org() string { return strings.TrimPrefix(c.CredentialSubject.ID, OrgPrefix) }

func (c Credential) Validity() (time.Time, time.Time, error) {
	from, err := time.Parse(time.RFC3339, c.ValidFrom)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("policy validFrom: %w", err)
	}
	until, err := time.Parse(time.RFC3339, c.ValidUntil)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("policy validUntil: %w", err)
	}
	return from, until, nil
}

func (c Credential) validate(pub ed25519.PublicKey) error {
	s := c.CredentialSubject
	switch {
	case len(c.Context) != 2 || c.Context[0] != mandate.ContextVC || c.Context[1] != ContextPolicy:
		return errors.New("policy @context is not the VC 2.0 and Euthyne policy contexts")
	case len(c.Type) != 2 || c.Type[0] != "VerifiableCredential" || c.Type[1] != CredentialType:
		return fmt.Errorf("policy type is not VerifiableCredential, %s", CredentialType)
	case c.Issuer != mandate.DIDKey(pub):
		return errors.New("policy issuer is not the key that signed it")
	case !strings.HasPrefix(s.ID, OrgPrefix) || !validName(strings.TrimPrefix(s.ID, OrgPrefix)):
		return errors.New("policy subject is not an org")
	case !idPattern.MatchString(s.Policy):
		return fmt.Errorf("policy id %q is not lowercase letters, digits, dots, dashes or underscores", s.Policy)
	case c.ID != ID(s.Policy, s.Version):
		return fmt.Errorf("policy credential id %q is not %s", c.ID, ID(s.Policy, s.Version))
	case s.Version < 1:
		return errors.New("policy version starts at 1")
	case s.Version > MaxVersion:
		return fmt.Errorf("policy version is above %d", MaxVersion)
	case s.Version == 1 && s.Previous != nil:
		return errors.New("policy version 1 names a previous version")
	case s.Version > 1 && s.Previous == nil:
		return errors.New("policy version after 1 lacks previous")
	case s.Language != Language:
		return fmt.Errorf("policy language %q is not %s", s.Language, Language)
	case s.Enforcement != ModeDryRun && s.Enforcement != ModeEnforce:
		return fmt.Errorf("policy enforcement %q is not %s or %s", s.Enforcement, ModeDryRun, ModeEnforce)
	case s.Scope != "" && s.Scope != ScopeEnrolledRepos && s.Scope != ScopeAllSessions:
		return fmt.Errorf("policy scope %q is not %s or %s", s.Scope, ScopeEnrolledRepos, ScopeAllSessions)
	case s.OnUndecidable != EffectDeny && s.OnUndecidable != EffectAllow:
		return fmt.Errorf("policy onUndecidable %q is not deny or allow", s.OnUndecidable)
	case !validEffect(s.DefaultEffect):
		return fmt.Errorf("policy defaultEffect %q is not allow, ask or deny", s.DefaultEffect)
	case s.RefreshSeconds < 60 || s.RefreshSeconds > 7*24*3600:
		return errors.New("policy refreshSeconds is not between 60 and 604800")
	case s.GraceSeconds < 0 || s.GraceSeconds > 30*24*3600:
		return errors.New("policy graceSeconds is not between 0 and 2592000")
	}
	if s.Previous != nil {
		if b, err := hex.DecodeString(*s.Previous); err != nil || len(b) != sha256.Size {
			return errors.New("policy previous is not a SHA-256 hex digest")
		}
	}
	if err := c.CredentialStatus.validate(); err != nil {
		return err
	}
	from, until, err := c.Validity()
	if err != nil {
		return err
	}
	if !until.After(from) {
		return errors.New("policy expires before it starts")
	}
	return s.validateRules()
}

func (e StatusEntry) validate() error {
	idx, err := strconv.Atoi(e.StatusListIndex)
	switch {
	case e.Type != StatusEntryType || e.StatusPurpose != PurposeRevoke:
		return fmt.Errorf("policy credentialStatus is not a %s for %s", StatusEntryType, PurposeRevoke)
	case err != nil || idx < 0 || idx >= StatusListBits || strconv.Itoa(idx) != e.StatusListIndex:
		return fmt.Errorf("policy statusListIndex %q is not an index below %d", e.StatusListIndex, StatusListBits)
	case e.StatusListCredential == "" || e.ID != e.StatusListCredential+"#"+e.StatusListIndex:
		return errors.New("policy credentialStatus id is not the status list credential and index")
	}
	return nil
}

func (s Subject) validateRules() error {
	seen := map[string]bool{}
	total := 0
	check := func(owner string, rules []Rule) error {
		matches := map[string]bool{}
		for _, r := range rules {
			total++
			switch {
			case !idPattern.MatchString(r.ID):
				return fmt.Errorf("%s: rule id %q is not lowercase letters, digits, dots, dashes or underscores", owner, r.ID)
			case seen[r.ID]:
				return fmt.Errorf("%s: rule id %q is used twice", owner, r.ID)
			case r.Effect == effectClassify:
				return fmt.Errorf("%s: rule %s: the classify effect needs the opt-in classifier tier, which this evaluator does not have", owner, r.ID)
			case !validEffect(r.Effect):
				return fmt.Errorf("%s: rule %s: effect %q is not allow, ask or deny", owner, r.ID, r.Effect)
			case !mandate.ValidRule(r.Match):
				return fmt.Errorf("%s: rule %s: %q is not a Tool or Tool(pattern) rule", owner, r.ID, r.Match)
			case isModeRule(r.Match) && r.Effect == EffectAllow:
				return fmt.Errorf("%s: rule %s: a Mode rule can only ask or deny", owner, r.ID)
			case isModeRule(r.Match) && !knownMode(modeName(r.Match)):
				return fmt.Errorf("%s: rule %s: %q is not a permission mode this evaluator knows", owner, r.ID, modeName(r.Match))
			case !matchable(r.Match):
				return fmt.Errorf("%s: rule %s: %q would never match: a tool name is case-sensitive and an MCP rule takes no pattern", owner, r.ID, r.Match)
			case r.Effect != EffectAllow && r.Reason == "":
				return fmt.Errorf("%s: rule %s: an %s rule needs a reason, it is what a blocked agent is told", owner, r.ID, r.Effect)
			case len(r.Reason) > 280 || strings.ContainsAny(r.Reason, "\x00\r\n"):
				return fmt.Errorf("%s: rule %s: reason is longer than 280 bytes or holds a line break", owner, r.ID)
			case matches[r.Effect+"\x00"+r.Match]:
				return fmt.Errorf("%s: rule %s repeats %s %s", owner, r.ID, r.Effect, r.Match)
			}
			seen[r.ID] = true
			matches[r.Effect+"\x00"+r.Match] = true
		}
		return nil
	}
	if err := check("policy", s.Rules); err != nil {
		return err
	}
	grants := map[string]bool{}
	for _, g := range s.Grants {
		owner := "grant " + g.ID
		if !idPattern.MatchString(g.ID) || grants[g.ID] {
			return fmt.Errorf("grant id %q is invalid or used twice", g.ID)
		}
		grants[g.ID] = true
		if err := g.validateTarget(); err != nil {
			return fmt.Errorf("%s: %w", owner, err)
		}
		if err := check(owner, g.Rules); err != nil {
			return err
		}
		if err := s.narrows(g); err != nil {
			return fmt.Errorf("%s widens the org policy: %w", owner, err)
		}
	}
	if total > MaxRules {
		return fmt.Errorf("policy holds %d rules, more than %d", total, MaxRules)
	}
	return nil
}

func (g Grant) validateTarget() error {
	switch g.Kind {
	case KindTeam, KindPerson:
		if len(g.Members) == 0 || len(g.AgentTypes) != 0 || (g.Kind == KindPerson && len(g.Members) != 1) {
			return fmt.Errorf("a %s grant names its members and no agent types (a person grant exactly one member)", g.Kind)
		}
		for _, m := range g.Members {
			if !humanPattern.MatchString(m) {
				return fmt.Errorf("member %q is not a provider:id human", m)
			}
		}
	case KindSubagent:
		if len(g.AgentTypes) == 0 || len(g.Members) != 0 {
			return errors.New("a subagent grant names agent types and no members")
		}
		for _, a := range g.AgentTypes {
			if !agentPattern.MatchString(a) {
				return fmt.Errorf("agent type %q is not a plain name", a)
			}
		}
	default:
		return fmt.Errorf("kind %q is not team, person or subagent", g.Kind)
	}
	return nil
}

func (s Subject) narrows(g Grant) error {
	if g.DefaultEffect != "" {
		if !validEffect(g.DefaultEffect) {
			return fmt.Errorf("defaultEffect %q is not allow, ask or deny", g.DefaultEffect)
		}
		if severity[g.DefaultEffect] < severity[s.DefaultEffect] {
			return fmt.Errorf("defaultEffect %s is looser than the org's %s", g.DefaultEffect, s.DefaultEffect)
		}
	}
	if g.OnUndecidable != "" {
		if g.OnUndecidable != EffectDeny && g.OnUndecidable != EffectAllow {
			return fmt.Errorf("onUndecidable %q is not deny or allow", g.OnUndecidable)
		}
		if severity[g.OnUndecidable] < severity[s.OnUndecidable] {
			return fmt.Errorf("onUndecidable %s is looser than the org's %s", g.OnUndecidable, s.OnUndecidable)
		}
	}
	var allowed []string
	for _, r := range s.Rules {
		if r.Effect == EffectAllow {
			allowed = append(allowed, r.Match)
		}
	}
	for _, r := range g.Rules {
		if r.Effect == EffectAllow && !slices.Contains(allowed, r.Match) {
			return fmt.Errorf("rule %s allows %s, which the org policy does not allow", r.ID, r.Match)
		}
	}
	return nil
}

func matchable(rule string) bool {
	tool, spec, hasSpec := strings.Cut(rule, "(")
	if strings.HasPrefix(tool, "mcp__") {
		return !hasSpec || spec == "*)"
	}
	for _, known := range knownTools {
		if strings.EqualFold(tool, known) && tool != known {
			return false
		}
	}
	return true
}

func ID(policy string, version int) string {
	return IDPrefix + policy + ":" + strconv.Itoa(version)
}

func validEffect(e string) bool {
	_, ok := severity[e]
	return ok
}

func validName(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsAny(s, " /\\:\x00") && strings.TrimSpace(s) == s
}

func signJSON(v any, priv ed25519.PrivateKey, created time.Time) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode credential: %w", err)
	}
	var doc map[string]any
	if err := jsonv2.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode credential: %w", err)
	}
	delete(doc, "proof")
	pub := priv.Public().(ed25519.PublicKey)
	proof, err := mandate.SignDocument(doc, priv, mandate.ProofOptions{Created: created, VerificationMethod: mandate.VerificationMethod(pub), ProofPurpose: mandate.ProofPurpose})
	if err != nil {
		return nil, err
	}
	doc["proof"] = proof
	signed, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode signed credential: %w", err)
	}
	return jcs.Canonicalize(signed)
}

func verifyJSON(raw []byte) (ed25519.PublicKey, []byte, error) {
	var doc map[string]any
	if err := jsonv2.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse: %w", err)
	}
	if doc == nil {
		return nil, nil, errors.New("not a JSON object")
	}
	pub, err := mandate.VerifyDocument(doc)
	if err != nil {
		return nil, nil, err
	}
	canonicalRaw, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("canonicalize: %w", err)
	}
	return pub, canonicalRaw, nil
}
