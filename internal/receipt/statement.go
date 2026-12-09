package receipt

import (
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"
)

const (
	PayloadType         = "application/vnd.in-toto+json"
	StatementType       = "https://in-toto.io/Statement/v1"
	ActionPredicateType = "https://euthyne.com/attestation/action/v1"

	ModelSourceHook       = "hook"
	ModelSourceTranscript = "transcript"
	ModelSourceUnknown    = "unknown"

	NoteMalformed         = "malformed"
	NotePolicyHookMissing = "policy_hook_missing"
	NotePolicyUndecided   = "policy_undecided"

	OutcomeOK          = "ok"
	OutcomeError       = "error"
	OutcomeDenied      = "denied"
	OutcomeInterrupted = "interrupted"

	CheckIn      = "in"
	CheckOut     = "out"
	CheckUnknown = "unknown"

	TierRule = "rule"
)

var digestSizes = map[string][]int{
	"md5": {16}, "sha1": {20}, "sha224": {28}, "sha512_224": {28}, "sha256": {32}, "sha512_256": {32},
	"sha384": {48}, "sha512": {64}, "sha3_224": {28}, "sha3_256": {32}, "sha3_384": {48}, "sha3_512": {64},
	"gitBlob": {20, 32}, "gitCommit": {20, 32}, "gitTag": {20, 32}, "gitTree": {20, 32}, "dirHash": {32},
}

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Action    `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Action struct {
	ID             string          `json:"id"`
	Time           int64           `json:"t"`
	OccurredAt     string          `json:"occurred_at,omitempty"`
	Test           bool            `json:"test,omitempty"`
	Notes          []string        `json:"notes,omitempty"`
	Org            string          `json:"org"`
	Device         string          `json:"device"`
	Human          string          `json:"human,omitempty"`
	Harness        Harness         `json:"harness"`
	Model          Model           `json:"model"`
	Agent          *Agent          `json:"agent,omitempty"`
	Session        Session         `json:"session"`
	Event          string          `json:"event"`
	EventType      string          `json:"event_type,omitempty"`
	Tool           *Tool           `json:"tool,omitempty"`
	Web            *Web            `json:"web,omitempty"`
	PermissionMode *PermissionMode `json:"permission_mode,omitempty"`
	Mandate        *MandateRef     `json:"mandate,omitempty"`
	Check          *Check          `json:"check,omitempty"`
	Policy         *PolicyRef      `json:"policy,omitempty"`
	Decision       *Decision       `json:"decision,omitempty"`
	Usage          *Usage          `json:"usage,omitempty"`
	Repo           *Repo           `json:"repo,omitempty"`
	Files          []File          `json:"files,omitempty"`
	Commit         string          `json:"commit,omitempty"`
	SaltKey        SaltKey         `json:"salt_key"`
}

type Harness struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type Model struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

type Agent struct {
	ID   string `json:"id"`
	Type string `json:"type,omitempty"`
}

type Session struct {
	ID   string   `json:"id"`
	Seq  uint64   `json:"seq"`
	Prev string   `json:"prev,omitempty"`
	Cert Envelope `json:"cert"`
}

type Tool struct {
	Name       string          `json:"name"`
	Kind       string          `json:"kind,omitempty"`
	UseID      string          `json:"use_id,omitempty"`
	Outcome    string          `json:"outcome,omitempty"`
	DurationMS *int64          `json:"duration_ms,omitempty"`
	StartedAt  string          `json:"started_at,omitempty"`
	MCP        *MCPTool        `json:"mcp,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
}

type MCPTool struct {
	Server string `json:"server"`
	Tool   string `json:"tool,omitempty"`
}

type Web struct {
	Kind   string `json:"kind"`
	Domain string `json:"domain,omitempty"`
}

type PermissionMode struct {
	Raw        string `json:"raw,omitempty"`
	Normalized string `json:"normalized"`
}

type MandateRef struct {
	ID      string `json:"id"`
	Digest  string `json:"digest"`
	Version int    `json:"version"`
}

type Check struct {
	Result string `json:"result"`
	Rule   string `json:"rule,omitempty"`
	Source string `json:"source"`
	Reason string `json:"reason,omitempty"`
}

type PolicyRef struct {
	ID              string `json:"id"`
	Digest          string `json:"digest"`
	Version         int    `json:"version"`
	StatusListIndex string `json:"status_list_index"`
	StatusCheckedAt string `json:"status_checked_at,omitempty"`
	Issuer          string `json:"issuer,omitempty"`
	IssuerTrustedAt string `json:"issuer_trusted_at,omitempty"`
}

type Decision struct {
	Effect    string `json:"effect"`
	Mode      string `json:"mode"`
	Tier      string `json:"tier"`
	Rule      string `json:"rule"`
	Source    string `json:"source"`
	Cause     string `json:"cause,omitempty"`
	Evaluator string `json:"evaluator"`
}

type Usage struct {
	TokensIn         int64    `json:"tokens_in"`
	TokensOut        int64    `json:"tokens_out"`
	TokensCacheRead  int64    `json:"tokens_cache_read"`
	TokensCacheWrite int64    `json:"tokens_cache_write"`
	CostUSD          float64  `json:"cost_usd"`
	Requests         int64    `json:"requests"`
	APIDurationMS    int64    `json:"api_duration_ms"`
	Models           []string `json:"models,omitempty"`
	Source           string   `json:"source"`
	Totals           *Totals  `json:"totals,omitempty"`
}

type Totals struct {
	TokensIn         int64   `json:"tokens_in"`
	TokensOut        int64   `json:"tokens_out"`
	TokensCacheRead  int64   `json:"tokens_cache_read"`
	TokensCacheWrite int64   `json:"tokens_cache_write"`
	CostUSD          float64 `json:"cost_usd"`
	Requests         int64   `json:"requests"`
	APIDurationMS    int64   `json:"api_duration_ms"`
}

type Repo struct {
	Remote string `json:"remote,omitempty"`
	Branch string `json:"branch,omitempty"`
	Head   string `json:"head,omitempty"`
}

type File struct {
	Path string `json:"path"`
	Blob string `json:"blob,omitempty"`
}

type SaltKey struct {
	ID    string `json:"id"`
	Epoch int    `json:"epoch"`
}

func NewStatement(subject []Subject, action Action) Statement {
	return Statement{
		Type:          StatementType,
		Subject:       subject,
		PredicateType: ActionPredicateType,
		Predicate:     action,
	}
}

func (s Statement) Marshal() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("encode statement: %w", err)
	}
	return payload, nil
}

func ParseStatement(payload []byte) (Statement, error) {
	var s Statement
	if err := decodeStrict(payload, &s); err != nil {
		return Statement{}, fmt.Errorf("decode statement: %w", err)
	}
	if err := s.validate(); err != nil {
		return Statement{}, err
	}
	return s, nil
}

func (s Statement) validate() error {
	if s.Type != StatementType {
		return fmt.Errorf("statement type %q, want %q", s.Type, StatementType)
	}
	if s.PredicateType != ActionPredicateType {
		return fmt.Errorf("predicate type %q, want %q", s.PredicateType, ActionPredicateType)
	}
	if len(s.Subject) == 0 {
		return errors.New("statement has no subject")
	}
	for i, sub := range s.Subject {
		if err := sub.validate(); err != nil {
			return fmt.Errorf("subject %d: %w", i, err)
		}
	}
	return s.Predicate.validate()
}

func (s Subject) validate() error {
	if len(s.Digest) == 0 {
		return errors.New("subject has no digest")
	}
	for alg, value := range s.Digest {
		sizes, known := digestSizes[alg]
		if !known {
			continue
		}
		raw, err := hex.DecodeString(value)
		if err != nil || hex.EncodeToString(raw) != value {
			return fmt.Errorf("%s digest is not lowercase hex", alg)
		}
		ok := false
		for _, n := range sizes {
			ok = ok || len(raw) == n
		}
		if !ok {
			return fmt.Errorf("%s digest has %d bytes", alg, len(raw))
		}
	}
	return nil
}

func (a Action) validate() error {
	if err := ValidateID(a.ID); err != nil {
		return err
	}
	switch {
	case a.Time <= 0:
		return errors.New("receipt has no device time")
	case a.Org == "":
		return errors.New("receipt has no org")
	case a.Device == "":
		return errors.New("receipt has no device")
	case a.Harness.Name == "":
		return errors.New("receipt has no harness")
	case a.Model.ID == "" || a.Model.Source == "":
		return errors.New("receipt has no model")
	case a.Session.ID == "":
		return errors.New("receipt has no session")
	case a.Session.Seq == 0:
		return errors.New("receipt session seq starts at 1")
	case a.Event == "":
		return errors.New("receipt has no event")
	case a.SaltKey.ID == "":
		return errors.New("receipt has no salt key")
	}
	for _, n := range a.Notes {
		if !knownNotes[n] {
			return fmt.Errorf("receipt note %q is not known", n)
		}
	}
	if a.OccurredAt != "" {
		if _, err := time.Parse(time.RFC3339Nano, a.OccurredAt); err != nil {
			return fmt.Errorf("receipt occurred_at: %w", err)
		}
	}
	if a.Check != nil {
		if !checkResults[a.Check.Result] || !checkSources[a.Check.Source] {
			return fmt.Errorf("receipt check %q from %q is not a known result and source", a.Check.Result, a.Check.Source)
		}
	}
	if a.Mandate != nil {
		if _, err := ParseDigest(a.Mandate.Digest); err != nil {
			return fmt.Errorf("receipt mandate: %w", err)
		}
		if a.Mandate.ID == "" || a.Mandate.Version < 1 {
			return errors.New("receipt mandate has no id or version")
		}
	}
	if p := a.Policy; p != nil {
		if _, err := ParseDigest(p.Digest); err != nil {
			return fmt.Errorf("receipt policy: %w", err)
		}
		if p.ID == "" || p.Version < 1 || p.StatusListIndex == "" {
			return errors.New("receipt policy has no id, version or status list index")
		}
	}
	if d := a.Decision; d != nil {
		if a.Policy == nil && d.Source != "undecidable" && d.Source != "protected" {
			return errors.New("receipt decision names no policy")
		}
		if !decisionEffects[d.Effect] || !decisionModes[d.Mode] || d.Tier != TierRule || !decisionSources[d.Source] || d.Rule == "" || d.Evaluator == "" {
			return fmt.Errorf("receipt decision %+v is not a known effect, mode, tier and source", *d)
		}
	}
	if u := a.Usage; u != nil && (u.TokensIn < 0 || u.TokensOut < 0 || u.TokensCacheRead < 0 || u.TokensCacheWrite < 0 || u.CostUSD < 0 || u.Requests < 0 || u.APIDurationMS < 0) {
		return errors.New("receipt usage has a negative count")
	}
	return nil
}

var (
	checkResults = map[string]bool{CheckIn: true, CheckOut: true, CheckUnknown: true}
	checkSources = map[string]bool{"harness_decision": true, "rule_match": true, "mode": true, "none": true}
	knownNotes   = map[string]bool{NoteMalformed: true, NotePolicyHookMissing: true, NotePolicyUndecided: true}

	decisionEffects = map[string]bool{"allow": true, "ask": true, "deny": true}
	decisionModes   = map[string]bool{"dry_run": true, "enforce": true}
	decisionSources = map[string]bool{"rule": true, "default": true, "undecidable": true, "protected": true}
)

func decodeStrict(data []byte, v any) error {
	return jsonv2.Unmarshal(data, v, jsonv2.RejectUnknownMembers(true))
}
