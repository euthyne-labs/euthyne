package policy

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

const (
	StatusListType       = "BitstringStatusListCredential"
	StatusListBits       = 131072
	maxStatusListBytes   = 1 << 20
	maxStatusCredentials = 64 << 10
)

type StatusList struct {
	Context           []string       `json:"@context"`
	ID                string         `json:"id"`
	Type              []string       `json:"type"`
	Issuer            string         `json:"issuer"`
	ValidFrom         string         `json:"validFrom"`
	ValidUntil        string         `json:"validUntil,omitempty"`
	CredentialSubject StatusSubject  `json:"credentialSubject"`
	Proof             *mandate.Proof `json:"proof,omitempty"`
}

type StatusSubject struct {
	ID            string `json:"id"`
	Type          string `json:"type"`
	StatusPurpose string `json:"statusPurpose"`
	EncodedList   string `json:"encodedList"`
}

type SignedStatus struct {
	List   StatusList
	Raw    []byte
	Digest string
	Issuer ed25519.PublicKey
	bits   []byte
}

func NewStatusList(id, issuer string, revoked []int, from time.Time) (StatusList, error) {
	bits := make([]byte, StatusListBits/8)
	for _, i := range revoked {
		if i < 0 || i >= StatusListBits {
			return StatusList{}, fmt.Errorf("status index %d is outside the list", i)
		}
		bits[i/8] |= 0x80 >> (i % 8)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(bits); err != nil {
		return StatusList{}, err
	}
	if err := zw.Close(); err != nil {
		return StatusList{}, err
	}
	return StatusList{
		Context:   []string{mandate.ContextVC},
		ID:        id,
		Type:      []string{"VerifiableCredential", StatusListType},
		Issuer:    issuer,
		ValidFrom: from.UTC().Format(time.RFC3339),
		CredentialSubject: StatusSubject{
			ID: id + "#list", Type: "BitstringStatusList", StatusPurpose: PurposeRevoke,
			EncodedList: "u" + base64.RawURLEncoding.EncodeToString(buf.Bytes()),
		},
	}, nil
}

func SignStatus(l StatusList, priv ed25519.PrivateKey, created time.Time) (SignedStatus, error) {
	if l.Issuer != mandate.DIDKey(priv.Public().(ed25519.PublicKey)) {
		return SignedStatus{}, errors.New("status list issuer is not the signing key")
	}
	l.Proof = nil
	raw, err := signJSON(l, priv, created)
	if err != nil {
		return SignedStatus{}, err
	}
	return ParseStatus(raw)
}

func ParseStatus(raw []byte) (SignedStatus, error) {
	if len(raw) > maxStatusCredentials {
		return SignedStatus{}, fmt.Errorf("status list credential exceeds %d bytes", maxStatusCredentials)
	}
	pub, canonicalRaw, err := verifyJSON(raw)
	if err != nil {
		return SignedStatus{}, fmt.Errorf("status list credential: %w", err)
	}
	var l StatusList
	if err := jsonv2.Unmarshal(raw, &l, jsonv2.RejectUnknownMembers(true)); err != nil {
		return SignedStatus{}, fmt.Errorf("decode status list credential: %w", err)
	}
	s := l.CredentialSubject
	switch {
	case len(l.Context) != 1 || l.Context[0] != mandate.ContextVC:
		return SignedStatus{}, errors.New("status list @context is not VC 2.0")
	case len(l.Type) != 2 || l.Type[0] != "VerifiableCredential" || l.Type[1] != StatusListType:
		return SignedStatus{}, fmt.Errorf("status list type is not VerifiableCredential, %s", StatusListType)
	case l.Issuer != mandate.DIDKey(pub):
		return SignedStatus{}, errors.New("status list issuer is not the key that signed it")
	case l.ID == "" || s.ID != l.ID+"#list" || s.Type != "BitstringStatusList" || s.StatusPurpose != PurposeRevoke:
		return SignedStatus{}, errors.New("status list subject is not a revocation BitstringStatusList of this credential")
	}
	if _, err := time.Parse(time.RFC3339, l.ValidFrom); err != nil {
		return SignedStatus{}, fmt.Errorf("status list validFrom: %w", err)
	}
	if l.ValidUntil != "" {
		if _, err := time.Parse(time.RFC3339, l.ValidUntil); err != nil {
			return SignedStatus{}, fmt.Errorf("status list validUntil: %w", err)
		}
	}
	bits, err := decodeList(s.EncodedList)
	if err != nil {
		return SignedStatus{}, err
	}
	sum := sha256.Sum256(canonicalRaw)
	return SignedStatus{List: l, Raw: canonicalRaw, Digest: hex.EncodeToString(sum[:]), Issuer: pub, bits: bits}, nil
}

func decodeList(encoded string) ([]byte, error) {
	b64, ok := strings.CutPrefix(encoded, "u")
	if !ok {
		return nil, errors.New("status list encodedList is not multibase base64url")
	}
	compressed, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("status list encodedList: %w", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("status list encodedList: %w", err)
	}
	bits, err := io.ReadAll(io.LimitReader(zr, maxStatusListBytes+1))
	if err != nil {
		return nil, fmt.Errorf("status list encodedList: %w", err)
	}
	if len(bits) < StatusListBits/8 || len(bits) > maxStatusListBytes {
		return nil, fmt.Errorf("status list holds %d bytes, want %d to %d", len(bits), StatusListBits/8, maxStatusListBytes)
	}
	return bits, nil
}

func (s SignedStatus) ValidFrom() time.Time {
	t, _ := time.Parse(time.RFC3339, s.List.ValidFrom)
	return t
}

func (s SignedStatus) Revoked(index int) bool {
	if index < 0 || index/8 >= len(s.bits) {
		return true
	}
	return s.bits[index/8]&(0x80>>(index%8)) != 0
}

func (s SignedStatus) RevokedIndexes() []int {
	var out []int
	for i := range len(s.bits) * 8 {
		if s.Revoked(i) {
			out = append(out, i)
		}
	}
	return out
}

func (s SignedStatus) Covers(p Signed) error {
	entry := p.Credential.CredentialStatus
	switch {
	case !bytes.Equal(s.Issuer, p.Issuer):
		return errors.New("the status list and the policy have different issuers")
	case s.List.ID != entry.StatusListCredential:
		return fmt.Errorf("status list %s is not the policy's list %s", s.List.ID, entry.StatusListCredential)
	}
	return nil
}

func Supersedes(prior, next Signed, st SignedStatus) error {
	if prior.Digest == next.Digest {
		return nil
	}
	pc, nc := prior.Credential, next.Credential
	priorFrom, _, err := pc.Validity()
	if err != nil {
		return err
	}
	nextFrom, _, err := nc.Validity()
	if err != nil {
		return err
	}
	priorIdx, _ := strconv.Atoi(pc.CredentialStatus.StatusListIndex)
	nextIdx, _ := strconv.Atoi(nc.CredentialStatus.StatusListIndex)
	ps, ns := pc.CredentialSubject, nc.CredentialSubject
	switch {
	case nc.Issuer != pc.Issuer:
		return fmt.Errorf("%w: policy issuer %s is not %s", ErrRollback, nc.Issuer, pc.Issuer)
	case !nextFrom.After(priorFrom):
		return fmt.Errorf("%w: policy valid from %s is not after %s", ErrRollback, nc.ValidFrom, pc.ValidFrom)
	case nextIdx <= priorIdx:
		return fmt.Errorf("%w: status index %d is not after %d", ErrRollback, nextIdx, priorIdx)
	case ns.Policy == ps.Policy && ns.Version <= ps.Version:
		return fmt.Errorf("%w: policy %s v%d does not supersede v%d", ErrRollback, ns.Policy, ns.Version, ps.Version)
	case ns.Policy == ps.Policy && (ns.Previous == nil || *ns.Previous != prior.Digest):
		return fmt.Errorf("%w: the policy's previous is not the digest of v%d", ErrRollback, ps.Version)
	case !st.Revoked(priorIdx):
		return fmt.Errorf("the status list does not revoke the superseded policy at index %d", priorIdx)
	}
	return nil
}
