package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	CertPayloadType = "application/vnd.euthyne.session-cert+json"
	MaxSessionTTL   = 24 * time.Hour
)

type SessionClaims struct {
	Session string
	Org     string
	Human   string
}

type SessionCert struct {
	Session   string `json:"session"`
	Org       string `json:"org"`
	Human     string `json:"human,omitempty"`
	DeviceKey string `json:"device_key"`
	Subkey    string `json:"subkey"`
	NotBefore int64  `json:"nbf"`
	NotAfter  int64  `json:"exp"`
}

type CertifiedKey struct {
	Cert   SessionCert
	Device ed25519.PublicKey
	Subkey ed25519.PublicKey
}

func (c SessionCert) Covers(t time.Time) bool {
	ms := t.UnixMilli()
	return ms >= c.NotBefore && ms <= c.NotAfter
}

func Certify(device ed25519.PrivateKey, claims SessionClaims, subkey ed25519.PublicKey, notBefore, notAfter time.Time) (Envelope, error) {
	cert := SessionCert{
		Session:   claims.Session,
		Org:       claims.Org,
		Human:     claims.Human,
		DeviceKey: base64.StdEncoding.EncodeToString(device.Public().(ed25519.PublicKey)),
		Subkey:    base64.StdEncoding.EncodeToString(subkey),
		NotBefore: notBefore.UnixMilli(),
		NotAfter:  notAfter.UnixMilli(),
	}
	if err := cert.validate(); err != nil {
		return Envelope{}, err
	}
	payload, err := json.Marshal(cert)
	if err != nil {
		return Envelope{}, fmt.Errorf("encode session certificate: %w", err)
	}
	return Sign(device, CertPayloadType, payload)
}

func VerifyCert(env Envelope) (CertifiedKey, error) {
	payload, err := DecodePayload(env)
	if err != nil {
		return CertifiedKey{}, fmt.Errorf("session certificate: %w", err)
	}
	var cert SessionCert
	if err := decodeStrict(payload, &cert); err != nil {
		return CertifiedKey{}, fmt.Errorf("decode session certificate: %w", err)
	}
	if err := cert.validate(); err != nil {
		return CertifiedKey{}, err
	}
	device, err := decodePublicKey(cert.DeviceKey)
	if err != nil {
		return CertifiedKey{}, fmt.Errorf("session certificate device key: %w", err)
	}
	subkey, err := decodePublicKey(cert.Subkey)
	if err != nil {
		return CertifiedKey{}, fmt.Errorf("session certificate subkey: %w", err)
	}
	if _, err := Open(device, env, CertPayloadType); err != nil {
		return CertifiedKey{}, fmt.Errorf("session certificate: %w", err)
	}
	return CertifiedKey{Cert: cert, Device: device, Subkey: subkey}, nil
}

func (c SessionCert) validate() error {
	switch {
	case c.Session == "":
		return errors.New("session certificate has no session")
	case c.Org == "":
		return errors.New("session certificate has no org")
	case c.NotBefore < 0:
		return errors.New("session certificate starts before 1970")
	case c.NotAfter <= c.NotBefore:
		return errors.New("session certificate expires before it starts")
	case c.NotAfter-c.NotBefore > MaxSessionTTL.Milliseconds():
		return fmt.Errorf("session certificate lifetime exceeds %s", MaxSessionTTL)
	}
	return nil
}

func decodePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := decodeCanonicalBase64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ed25519 public key has %d bytes", len(b))
	}
	return ed25519.PublicKey(b), nil
}
