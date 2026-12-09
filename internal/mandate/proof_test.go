package mandate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const (
	w3cPublicKey = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2"
	w3cSecretKey = "z3u2en7t5LR2WtQH5PfFqMqwVHBeXouLzo6haApm8XHqvjxq"
	w3cProof     = "z2HnFSSPPBzR36zdDgK8PbEHeXbR56YF24jwMpt3R1eHXQzJDMWS93FCzpvJpwTWd3GAVFuUfjoJdcnTMuVor51aX"
	w3cUnsigned  = `{
    "@context": ["https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/examples/v2"],
    "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
    "type": ["VerifiableCredential", "AlumniCredential"],
    "name": "Alumni Credential",
    "description": "A minimum viable example of an Alumni Credential.",
    "issuer": "https://vc.example/issuers/5678",
    "validFrom": "2023-01-01T00:00:00Z",
    "credentialSubject": {"id": "did:example:abcdefgh", "alumniOf": "The School of Examples"}
}`
)

func w3cKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	raw, err := decodeMultibase(w3cSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 34 || raw[0] != 0x80 || raw[1] != 0x26 {
		t.Fatalf("secret key multicodec %x", raw[:2])
	}
	return ed25519.NewKeyFromSeed(raw[2:])
}

func TestW3CVectorEddsaJcs2022(t *testing.T) {
	priv := w3cKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	if got := PublicKeyMultibase(pub); got != w3cPublicKey {
		t.Fatalf("public key multibase %s, want %s", got, w3cPublicKey)
	}
	doc, err := decodeDocument([]byte(w3cUnsigned))
	if err != nil {
		t.Fatal(err)
	}
	created, _ := time.Parse(time.RFC3339, "2023-02-24T23:36:38Z")
	proof, err := SignDocument(doc, priv, ProofOptions{Created: created, VerificationMethod: VerificationMethod(pub), ProofPurpose: ProofPurpose})
	if err != nil {
		t.Fatal(err)
	}
	if proof["proofValue"] != w3cProof {
		t.Fatalf("proofValue %s, want the W3C test vector %s", proof["proofValue"], w3cProof)
	}
	doc["proof"] = proof
	got, err := VerifyDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Equal(pub) {
		t.Fatal("verified with another key")
	}
	doc["name"] = "Alumni Credential!"
	if _, err := VerifyDocument(doc); err == nil {
		t.Fatal("a modified credential still verifies")
	}
}

func TestDIDKeyRoundTrip(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, did := range []string{DIDKey(pub), VerificationMethod(pub)} {
		got, err := ParseDIDKey(did)
		if err != nil || !got.Equal(pub) {
			t.Fatalf("ParseDIDKey(%s) = %x, %v", did, got, err)
		}
	}
	if !strings.HasPrefix(DIDKey(pub), "did:key:z6Mk") {
		t.Fatalf("did:key %s lacks the Ed25519 multicodec prefix", DIDKey(pub))
	}
	for _, bad := range []string{"did:web:example.com", "did:key:z6Mk#other", "did:key:zzz", DIDKey(pub) + "#" + "z6Mkother"} {
		if _, err := ParseDIDKey(bad); err == nil {
			t.Fatalf("ParseDIDKey accepted %q", bad)
		}
	}
}

func TestBase58LeadingZeros(t *testing.T) {
	for _, b := range [][]byte{{0}, {0, 0, 1}, {0xff, 0x00}, {}} {
		if len(b) == 0 {
			continue
		}
		got, err := decodeBase58(encodeBase58(b))
		if err != nil || string(got) != string(b) {
			t.Fatalf("round trip of %x gave %x, %v", b, got, err)
		}
	}
}

func TestVerifyRejectsProofVariants(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := decodeDocument([]byte(w3cUnsigned))
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignDocument(doc, priv, ProofOptions{Created: time.Unix(1760000000, 0), VerificationMethod: VerificationMethod(priv.Public().(ed25519.PublicKey)), ProofPurpose: ProofPurpose})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(p map[string]any){
		"other suite":   func(p map[string]any) { p["cryptosuite"] = "eddsa-rdfc-2022" },
		"other purpose": func(p map[string]any) { p["proofPurpose"] = "authentication" },
		"bad created":   func(p map[string]any) { p["created"] = "yesterday" },
		"no value":      func(p map[string]any) { delete(p, "proofValue") },
		"other context": func(p map[string]any) { p["@context"] = []any{"https://example.com"} },
		"other key":     func(p map[string]any) { p["verificationMethod"] = VerificationMethod(make(ed25519.PublicKey, 32)) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(proof)
			var p map[string]any
			if err := json.Unmarshal(raw, &p); err != nil {
				t.Fatal(err)
			}
			mutate(p)
			d := map[string]any{}
			for k, v := range doc {
				d[k] = v
			}
			d["proof"] = p
			if _, err := VerifyDocument(d); err == nil {
				t.Fatal("proof verified")
			}
		})
	}
}
