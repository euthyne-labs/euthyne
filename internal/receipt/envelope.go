package receipt

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

const LeafTypeAction byte = 0x01

type Digest [sha256.Size]byte

func (d Digest) String() string { return hex.EncodeToString(d[:]) }

func ParseDigest(s string) (Digest, error) {
	var d Digest
	b, err := hex.DecodeString(s)
	if err != nil {
		return d, fmt.Errorf("parse digest %q: %w", s, err)
	}
	if len(b) != len(d) || hex.EncodeToString(b) != s {
		return d, fmt.Errorf("digest %q is not 64 lowercase hex characters", s)
	}
	copy(d[:], b)
	return d, nil
}

func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func MarshalEnvelope(env Envelope) ([]byte, error) {
	b, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	return b, nil
}

func DigestOf(env Envelope) (Digest, error) {
	b, err := MarshalEnvelope(env)
	if err != nil {
		return Digest{}, err
	}
	return sha256.Sum256(b), nil
}

func LeafData(d Digest) []byte {
	return append([]byte{LeafTypeAction}, d[:]...)
}

func Sign(key ed25519.PrivateKey, payloadType string, payload []byte) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("sign %s payload: ed25519 private key missing", payloadType)
	}
	return SignAs(key, Fingerprint(key.Public().(ed25519.PublicKey)), payloadType, payload)
}

func SignAs(key ed25519.PrivateKey, keyID, payloadType string, payload []byte) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("sign %s payload: ed25519 private key missing", payloadType)
	}
	if keyID == "" {
		return Envelope{}, fmt.Errorf("sign %s payload: no keyid", payloadType)
	}
	sig := ed25519.Sign(key, PAE(payloadType, payload))
	return Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []Signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

func PAE(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, 32+len(payloadType)+len(payload))
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	return append(out, payload...)
}

func DecodePayload(env Envelope) ([]byte, error) {
	payload, err := decodeCanonicalBase64(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("envelope payload: %w", err)
	}
	return payload, nil
}

func Open(pub ed25519.PublicKey, env Envelope, payloadType string) ([]byte, error) {
	return OpenAs(pub, Fingerprint(pub), env, payloadType)
}

func OpenAs(pub ed25519.PublicKey, keyID string, env Envelope, payloadType string) ([]byte, error) {
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("payload type %q, want %q", env.PayloadType, payloadType)
	}
	if len(env.Signatures) != 1 {
		return nil, fmt.Errorf("envelope has %d signatures, want 1", len(env.Signatures))
	}
	if env.Signatures[0].KeyID != keyID {
		return nil, fmt.Errorf("signature keyid %q is not the signer %s", env.Signatures[0].KeyID, keyID)
	}
	sig, err := decodeCanonicalBase64(env.Signatures[0].Sig)
	if err != nil {
		return nil, fmt.Errorf("envelope signature: %w", err)
	}
	payload, err := DecodePayload(env)
	if err != nil {
		return nil, err
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, PAE(env.PayloadType, payload), sig) {
		return nil, fmt.Errorf("signature by %s does not verify: ed25519 signature mismatch", Fingerprint(pub))
	}
	return payload, nil
}

func decodeCanonicalBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("base64 is not in canonical form")
	}
	return b, nil
}
