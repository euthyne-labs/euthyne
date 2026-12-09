package policy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/keys"
)

const PinKeyName = "policy-pin"

var ErrNotPinned = errors.New("the policy issuer is not the one pinned on this device")

type Pin struct {
	Org         string `json:"org"`
	Issuer      string `json:"issuer"`
	TrustedAt   string `json:"trusted_at,omitempty"`
	Digest      string `json:"digest,omitempty"`
	ValidFrom   string `json:"valid_from,omitempty"`
	StatusIndex int    `json:"status_index,omitempty"`
	StatusList  string `json:"status_list,omitempty"`
	OpenList    bool   `json:"open_list,omitempty"`
	Scope       string `json:"scope,omitempty"`

	Floors map[string]Floor `json:"floors,omitempty"`
}

type Floor struct {
	ValidFrom   string `json:"valid_from"`
	RevokedBits string `json:"revoked_bits,omitempty"`

	PolicyDigest    string `json:"policy_digest,omitempty"`
	PolicyValidFrom string `json:"policy_valid_from,omitempty"`
	PolicyIndex     int    `json:"policy_index,omitempty"`
}

func LoadPin(ks keys.KeyStore, org string) (Pin, bool, error) {
	raw, err := ks.Get(PinKeyName)
	if errors.Is(err, keys.ErrNotFound) {
		return Pin{}, false, nil
	}
	if err != nil {
		return Pin{}, false, err
	}
	var pin Pin
	if err := json.Unmarshal(raw, &pin); err != nil {
		return Pin{}, true, fmt.Errorf("decode policy pin: %w", err)
	}
	if pin.Org != org {
		return Pin{}, false, nil
	}
	if pin.Issuer == "" {
		return Pin{}, true, errors.New("the policy pin names no issuer")
	}
	for key, f := range pin.Floors {
		if _, err := f.revoked(); err != nil {
			return Pin{}, true, fmt.Errorf("policy pin floor %s: %w", key, err)
		}
	}
	return pin, true, nil
}

func AnyPin(ks keys.KeyStore) bool {
	_, err := ks.Get(PinKeyName)
	return err == nil
}

func SavePin(ks keys.KeyStore, pin Pin) error {
	raw, err := json.Marshal(pin)
	if err != nil {
		return err
	}
	return ks.Put(PinKeyName, raw)
}

func floorKey(issuer, list string) string { return issuer + " " + list }

func (pin Pin) Next(p Signed, st SignedStatus) (Pin, error) {
	bits, err := packRevoked(st)
	if err != nil {
		return Pin{}, err
	}
	idx, _ := strconv.Atoi(p.Credential.CredentialStatus.StatusListIndex)
	next := pin
	next.Floors = maps.Clone(pin.Floors)
	if next.Floors == nil {
		next.Floors = map[string]Floor{}
	}
	next.Org, next.Issuer, next.Digest, next.ValidFrom, next.StatusIndex = p.Credential.Org(), p.Credential.Issuer, p.Digest, p.Credential.ValidFrom, idx
	next.StatusList, next.OpenList, next.Scope = st.List.ID, false, p.Subject().Scope
	next.Floors[floorKey(st.List.Issuer, st.List.ID)] = Floor{
		ValidFrom: st.List.ValidFrom, RevokedBits: bits,
		PolicyDigest: p.Digest, PolicyValidFrom: p.Credential.ValidFrom, PolicyIndex: idx,
	}
	return next, nil
}

func (pin Pin) Same(other Pin) bool {
	return pin.Org == other.Org && pin.Issuer == other.Issuer && pin.TrustedAt == other.TrustedAt && pin.Digest == other.Digest &&
		pin.ValidFrom == other.ValidFrom && pin.StatusIndex == other.StatusIndex && pin.StatusList == other.StatusList &&
		pin.OpenList == other.OpenList && pin.Scope == other.Scope && maps.Equal(pin.Floors, other.Floors)
}

func (pin Pin) Retrust(org, issuer string, at time.Time) Pin {
	next := pin
	next.Org, next.TrustedAt = org, at.UTC().Format(time.RFC3339)
	next.Floors = maps.Clone(pin.Floors)
	if issuer == pin.Issuer {
		return next
	}
	next.Issuer, next.Digest, next.ValidFrom, next.StatusIndex, next.StatusList, next.OpenList = issuer, "", "", 0, "", true
	var latest time.Time
	for key, f := range pin.Floors {
		list, ok := strings.CutPrefix(key, issuer+" ")
		if !ok {
			continue
		}
		at, err := time.Parse(time.RFC3339, f.ValidFrom)
		if err != nil || !next.OpenList && !at.After(latest) {
			continue
		}
		latest = at
		next.StatusList, next.OpenList = list, false
		next.Digest, next.ValidFrom, next.StatusIndex = f.PolicyDigest, f.PolicyValidFrom, f.PolicyIndex
	}
	return next
}

func (pin Pin) revokedForIssuer(issuer string, idx int) bool {
	for key, f := range pin.Floors {
		if !strings.HasPrefix(key, issuer+" ") {
			continue
		}
		revoked, err := f.revoked()
		if err != nil || bitSet(revoked, idx) {
			return true
		}
	}
	return false
}

func NotFuture(p Signed, st SignedStatus, now time.Time) error {
	from, _, err := p.Credential.Validity()
	if err != nil {
		return err
	}
	switch {
	case from.After(now.Add(clockSkew)):
		return fmt.Errorf("the policy is valid only from %s, too far ahead of this machine's clock", p.Credential.ValidFrom)
	case st.ValidFrom().After(now.Add(clockSkew)):
		return fmt.Errorf("the status list is valid only from %s, too far ahead of this machine's clock", st.List.ValidFrom)
	}
	return nil
}

func (pin Pin) AdmitsStatus(st SignedStatus) error {
	if st.List.Issuer != pin.Issuer {
		return fmt.Errorf("%w: status list signed by %s, pinned %s", ErrNotPinned, st.List.Issuer, pin.Issuer)
	}
	if st.List.ID != pin.StatusList && !pin.OpenList {
		return fmt.Errorf("%w: status list %s is not the pinned list %s; run euthyne policy trust to accept another", ErrRollback, st.List.ID, pin.StatusList)
	}
	f, ok := pin.Floors[floorKey(st.List.Issuer, st.List.ID)]
	if !ok {
		if pin.OpenList {
			return nil
		}
		return fmt.Errorf("%w: the pin holds no floor for status list %s", ErrRollback, st.List.ID)
	}
	pinned, err := time.Parse(time.RFC3339, f.ValidFrom)
	if err != nil || st.ValidFrom().Before(pinned) {
		return fmt.Errorf("%w: status list from %s is older than the pinned %s", ErrRollback, st.List.ValidFrom, f.ValidFrom)
	}
	revoked, err := f.revoked()
	if err != nil {
		return err
	}
	for i := range len(revoked) * 8 {
		if bitSet(revoked, i) && !st.Revoked(i) {
			return fmt.Errorf("%w: the status list clears index %d, pinned as revoked, and revocation is final", ErrRollback, i)
		}
	}
	return nil
}

func (pin Pin) RevokedIndex(p Signed) bool {
	entry := p.Credential.CredentialStatus
	f, ok := pin.Floors[floorKey(p.Credential.Issuer, entry.StatusListCredential)]
	if !ok {
		return false
	}
	idx, _ := strconv.Atoi(entry.StatusListIndex)
	revoked, err := f.revoked()
	return err != nil || bitSet(revoked, idx)
}

func (pin Pin) Admits(p Signed) error {
	if p.Credential.Issuer != pin.Issuer {
		return fmt.Errorf("%w: got %s, pinned %s; run euthyne policy trust <did> to accept a new org key", ErrNotPinned, p.Credential.Issuer, pin.Issuer)
	}
	if list := p.Credential.CredentialStatus.StatusListCredential; list != pin.StatusList && !pin.OpenList {
		return fmt.Errorf("%w: the policy's status list %s is not the pinned list %s", ErrRollback, list, pin.StatusList)
	}
	idx, _ := strconv.Atoi(p.Credential.CredentialStatus.StatusListIndex)
	if pin.RevokedIndex(p) || pin.OpenList && pin.revokedForIssuer(p.Credential.Issuer, idx) {
		return fmt.Errorf("%w: policy %s is pinned as revoked on this device", ErrRollback, p.Credential.ID)
	}
	if pin.Digest == p.Digest {
		return nil
	}
	if pin.Digest == "" {
		if pin.OpenList {
			return nil
		}
		return fmt.Errorf("%w: the pin holds no policy and was not opened by euthyne policy trust", ErrRollback)
	}
	from, _, err := p.Credential.Validity()
	if err != nil {
		return err
	}
	pinned, err := time.Parse(time.RFC3339, pin.ValidFrom)
	if err != nil || !from.After(pinned) || idx <= pin.StatusIndex {
		return fmt.Errorf("%w: policy from %s at index %d is not newer than the one this device last held", ErrRollback, p.Credential.ValidFrom, idx)
	}
	return nil
}

func packRevoked(st SignedStatus) (string, error) {
	last := -1
	for i := len(st.bits) - 1; i >= 0; i-- {
		if st.bits[i] != 0 {
			last = i
			break
		}
	}
	if last < 0 {
		return "", nil
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(st.bits[:last+1]); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}

func (f Floor) revoked() ([]byte, error) {
	if f.RevokedBits == "" {
		return nil, nil
	}
	compressed, err := base64.RawURLEncoding.DecodeString(f.RevokedBits)
	if err != nil {
		return nil, fmt.Errorf("revocations: %w", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("revocations: %w", err)
	}
	bits, err := io.ReadAll(io.LimitReader(zr, StatusListBits/8+1))
	if err != nil || len(bits) > StatusListBits/8 {
		return nil, errors.New("revocations are not a bounded bitmap")
	}
	return bits, nil
}

func bitSet(bits []byte, i int) bool {
	return i >= 0 && i/8 < len(bits) && bits[i/8]&(0x80>>(i%8)) != 0
}
