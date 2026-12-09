package mandate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/jcs"
)

const (
	LeafType           byte = 0x05
	ContextVC               = "https://www.w3.org/ns/credentials/v2"
	ContextMandate          = "https://euthyne.com/ns/mandate/v1"
	CredentialType          = "EuthyneSessionMandate"
	IDPrefix                = "urn:euthyne:mandate:"
	SessionPrefix           = "urn:euthyne:session:"
	SettingsPrefix          = "urn:euthyne:settings:claude-code:"
	MaxCredentialBytes      = 256 << 10
	AgentAutomatic          = "automatic"
)

type Credential struct {
	Context           []string          `json:"@context"`
	Type              []string          `json:"type"`
	ID                string            `json:"id"`
	Issuer            string            `json:"issuer"`
	ValidFrom         string            `json:"validFrom"`
	ValidUntil        string            `json:"validUntil"`
	CredentialSubject Subject           `json:"credentialSubject"`
	RelatedResource   []RelatedResource `json:"relatedResource,omitempty"`
	Proof             *Proof            `json:"proof,omitempty"`
}

type Proof struct {
	Context            []string `json:"@context,omitempty"`
	Type               string   `json:"type"`
	Cryptosuite        string   `json:"cryptosuite"`
	Created            string   `json:"created"`
	VerificationMethod string   `json:"verificationMethod"`
	ProofPurpose       string   `json:"proofPurpose"`
	ProofValue         string   `json:"proofValue"`
}

type RelatedResource struct {
	ID        string `json:"id"`
	DigestSRI string `json:"digestSRI"`
}

type Subject struct {
	ID                 string      `json:"id"`
	AgentKind          string      `json:"agentKind"`
	Agent              string      `json:"agent"`
	Harness            Harness     `json:"harness"`
	Principal          Principal   `json:"principal"`
	PermissionMode     Mode        `json:"permissionMode"`
	DefaultMode        string      `json:"defaultMode,omitempty"`
	DisableBypassMode  bool        `json:"disableBypassPermissionsMode,omitempty"`
	Rules              Rules       `json:"rules"`
	Scope              []Scope     `json:"scope"`
	MCPServers         []MCPServer `json:"mcpServers"`
	WorkingDirectories []string    `json:"workingDirectories"`
	Sandbox            Sandbox     `json:"sandbox"`
	Spend              Spend       `json:"spend"`
	Version            int         `json:"version"`
	Previous           *string     `json:"previous"`
}

type Harness struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Surface string `json:"surface"`
}

type Principal struct {
	Human  string `json:"human,omitempty"`
	Org    string `json:"org"`
	Device string `json:"device"`
	Act    *Act   `json:"act"`
}

type Act struct {
	Sub string `json:"sub"`
	Act *Act   `json:"act,omitempty"`
}

type Mode struct {
	Raw        string `json:"raw,omitempty"`
	Normalized string `json:"normalized"`
	Source     string `json:"source"`
}

type Rules struct {
	Allow    []string     `json:"allow"`
	Ask      []string     `json:"ask"`
	Deny     []string     `json:"deny"`
	Verbatim bool         `json:"verbatim"`
	Scoped   []ScopedRule `json:"scoped,omitempty"`
}

type ScopedRule struct {
	Rule  string `json:"rule"`
	List  string `json:"list"`
	Scope string `json:"scope"`
}

type Scope struct {
	Type       string   `json:"type"`
	Actions    []string `json:"actions"`
	Identifier string   `json:"identifier"`
	Privileges []string `json:"privileges,omitempty"`
}

type MCPServer struct {
	Name      string   `json:"name"`
	Transport string   `json:"transport"`
	Source    string   `json:"source"`
	Scopes    []string `json:"scopes"`
	Enabled   *bool    `json:"enabled,omitempty"`
}

type Sandbox struct {
	Enabled                  bool            `json:"enabled"`
	AutoAllowBashIfSandboxed *bool           `json:"autoAllowBashIfSandboxed,omitempty"`
	AllowUnsandboxedCommands *bool           `json:"allowUnsandboxedCommands,omitempty"`
	ExcludedCommands         []string        `json:"excludedCommands,omitempty"`
	Network                  *SandboxNetwork `json:"network,omitempty"`
	Filesystem               *SandboxFiles   `json:"filesystem,omitempty"`
}

type SandboxNetwork struct {
	AllowedDomains []string `json:"allowedDomains,omitempty"`
	DeniedDomains  []string `json:"deniedDomains,omitempty"`
}

type SandboxFiles struct {
	AllowWrite []string `json:"allowWrite,omitempty"`
	DenyWrite  []string `json:"denyWrite,omitempty"`
	DenyRead   []string `json:"denyRead,omitempty"`
}

type Spend struct {
	Allowance  *Allowance `json:"allowance"`
	Merchants  []string   `json:"merchants"`
	Categories []string   `json:"categories"`
}

type Allowance struct {
	Amount   string `json:"amount"`
	Currency string `json:"currency"`
	Period   string `json:"period"`
}

type Signed struct {
	Credential Credential
	Raw        []byte
	Digest     string
	Issuer     ed25519.PublicKey
}

func Sign(c Credential, priv ed25519.PrivateKey, created time.Time) (Signed, error) {
	pub := priv.Public().(ed25519.PublicKey)
	if c.Issuer != DIDKey(pub) {
		return Signed{}, fmt.Errorf("credential issuer %s is not the signing key %s", c.Issuer, DIDKey(pub))
	}
	c.Proof = nil
	doc, err := toDocument(c)
	if err != nil {
		return Signed{}, err
	}
	proof, err := SignDocument(doc, priv, ProofOptions{Created: created, VerificationMethod: VerificationMethod(pub), ProofPurpose: ProofPurpose})
	if err != nil {
		return Signed{}, err
	}
	doc["proof"] = proof
	raw, err := canonical(doc)
	if err != nil {
		return Signed{}, fmt.Errorf("canonicalize signed credential: %w", err)
	}
	return Parse(raw)
}

func Parse(raw []byte) (Signed, error) {
	if len(raw) > MaxCredentialBytes {
		return Signed{}, fmt.Errorf("credential exceeds %d bytes", MaxCredentialBytes)
	}
	doc, err := decodeDocument(raw)
	if err != nil {
		return Signed{}, err
	}
	pub, err := VerifyDocument(doc)
	if err != nil {
		return Signed{}, err
	}
	var c Credential
	if err := jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)); err != nil {
		return Signed{}, fmt.Errorf("decode mandate credential: %w", err)
	}
	if err := c.validate(pub); err != nil {
		return Signed{}, err
	}
	canonicalRaw, err := jcs.Canonicalize(raw)
	if err != nil {
		return Signed{}, fmt.Errorf("canonicalize mandate credential: %w", err)
	}
	sum := sha256.Sum256(canonicalRaw)
	return Signed{Credential: c, Raw: canonicalRaw, Digest: hex.EncodeToString(sum[:]), Issuer: pub}, nil
}

func (c Credential) validate(pub ed25519.PublicKey) error {
	switch {
	case len(c.Context) < 2 || c.Context[0] != ContextVC || c.Context[1] != ContextMandate:
		return errors.New("mandate @context is not the VC 2.0 and Euthyne mandate contexts")
	case len(c.Type) != 2 || c.Type[0] != "VerifiableCredential" || c.Type[1] != CredentialType:
		return fmt.Errorf("mandate type is not VerifiableCredential, %s", CredentialType)
	case !strings.HasPrefix(c.ID, IDPrefix+"mdt_"):
		return fmt.Errorf("mandate id %q lacks the %smdt_ prefix", c.ID, IDPrefix)
	case c.Issuer != DIDKey(pub):
		return errors.New("mandate issuer is not the key that signed it")
	case !strings.HasPrefix(c.CredentialSubject.ID, SessionPrefix):
		return errors.New("mandate subject is not a session")
	case c.CredentialSubject.Version < 1:
		return errors.New("mandate version starts at 1")
	case c.CredentialSubject.Version == 1 && c.CredentialSubject.Previous != nil:
		return errors.New("mandate version 1 names a previous version")
	case c.CredentialSubject.Version > 1 && c.CredentialSubject.Previous == nil:
		return errors.New("mandate version after 1 lacks previous")
	case c.CredentialSubject.Principal.Org == "" || c.CredentialSubject.Principal.Device == "":
		return errors.New("mandate principal lacks org or device")
	}
	if c.CredentialSubject.Previous != nil {
		if b, err := hex.DecodeString(*c.CredentialSubject.Previous); err != nil || len(b) != sha256.Size {
			return errors.New("mandate previous is not a SHA-256 hex digest")
		}
	}
	from, until, err := c.Validity()
	if err != nil {
		return err
	}
	if !until.After(from) {
		return errors.New("mandate expires before it starts")
	}
	return nil
}

func (c Credential) Validity() (time.Time, time.Time, error) {
	from, err := time.Parse(time.RFC3339, c.ValidFrom)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("mandate validFrom: %w", err)
	}
	until, err := time.Parse(time.RFC3339, c.ValidUntil)
	if err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("mandate validUntil: %w", err)
	}
	return from, until, nil
}

func (c Credential) Session() string {
	return strings.TrimPrefix(c.CredentialSubject.ID, SessionPrefix)
}

func LeafData(digest string) ([]byte, error) {
	d, err := hex.DecodeString(digest)
	if err != nil || len(d) != sha256.Size {
		return nil, fmt.Errorf("mandate digest %q is not SHA-256 hex", digest)
	}
	return append([]byte{LeafType}, d...), nil
}

func toDocument(c Credential) (map[string]any, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("encode mandate credential: %w", err)
	}
	return decodeDocument(raw)
}
