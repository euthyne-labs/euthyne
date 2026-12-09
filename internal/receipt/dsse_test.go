//go:build !js

package receipt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

type libKey struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func (k libKey) Sign(_ context.Context, data []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, data), nil
}

func (k libKey) Verify(_ context.Context, data, sig []byte) error {
	if !ed25519.Verify(k.pub, data, sig) {
		return errors.New("mismatch")
	}
	return nil
}

func (k libKey) KeyID() (string, error)   { return Fingerprint(k.pub), nil }
func (k libKey) Public() crypto.PublicKey { return k.pub }

func TestEnvelopesInteroperateWithTheDSSELibrary(t *testing.T) {
	priv := newKey(t)
	k := libKey{priv: priv, pub: priv.Public().(ed25519.PublicKey)}
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)

	ours, err := Sign(priv, PayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := dsse.NewEnvelopeVerifier(k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(context.Background(), &ours); err != nil {
		t.Fatalf("the DSSE library rejects our envelope: %v", err)
	}
	signer, err := dsse.NewEnvelopeSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := signer.SignPayload(context.Background(), PayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(k.pub, *theirs, PayloadType); err != nil || string(got) != string(payload) {
		t.Fatalf("we reject the DSSE library's envelope: %v", err)
	}
	a, _ := MarshalEnvelope(ours)
	b, _ := MarshalEnvelope(*theirs)
	if string(a) != string(b) {
		t.Fatalf("envelope bytes differ:\n%s\n%s", a, b)
	}
}
