package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

var testNow = time.UnixMilli(1760000000000).UTC()

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func testAction(t *testing.T, device, subkey ed25519.PrivateKey) Action {
	t.Helper()
	cert, err := Certify(device, SessionClaims{Session: "sess-1", Org: "local"}, subkey.Public().(ed25519.PublicKey), testNow, testNow.Add(MaxSessionTTL))
	if err != nil {
		t.Fatal(err)
	}
	return Action{
		ID:      "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W",
		Time:    testNow.UnixMilli(),
		Org:     "local",
		Device:  Fingerprint(device.Public().(ed25519.PublicKey)),
		Harness: Harness{Name: "claude-code"},
		Model:   Model{ID: "unknown", Source: ModelSourceUnknown},
		Session: Session{ID: "sess-1", Seq: 1, Cert: cert},
		Event:   "PostToolUse",
		Tool:    &Tool{Name: "Bash", UseID: "toolu_1", Outcome: OutcomeOK},
		SaltKey: SaltKey{ID: "f1304f42bd63bff3", Epoch: 1},
	}
}

func testStatement(t *testing.T, device, subkey ed25519.PrivateKey) Statement {
	t.Helper()
	subject := []Subject{Commit(testCommitmentKey(), "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W", "hook_payload", []byte("{}"))}
	return NewStatement(subject, testAction(t, device, subkey))
}

func TestStatementRoundTrip(t *testing.T) {
	device, subkey := newKey(t), newKey(t)
	payload, err := testStatement(t, device, subkey).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseStatement(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.Predicate.ID != "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W" || got.Predicate.Session.Seq != 1 {
		t.Fatalf("unexpected predicate %+v", got.Predicate)
	}
	if got.Type != "https://in-toto.io/Statement/v1" {
		t.Fatalf("type = %s", got.Type)
	}
}

func TestStatementRejectsInvalid(t *testing.T) {
	device, subkey := newKey(t), newKey(t)
	cases := map[string]func(*Statement){
		"empty subject":        func(s *Statement) { s.Subject = nil },
		"short digest":         func(s *Statement) { s.Subject[0].Digest["sha256"] = "abcd" },
		"wrong predicate type": func(s *Statement) { s.PredicateType = "https://example.com/other" },
		"legacy type":          func(s *Statement) { s.Type = "https://in-toto.io/Statement/v0.1" },
		"missing receipt id":   func(s *Statement) { s.Predicate.ID = "" },
		"zero seq":             func(s *Statement) { s.Predicate.Session.Seq = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := testStatement(t, device, subkey)
			mutate(&s)
			if _, err := s.Marshal(); err == nil {
				t.Fatal("Marshal accepted an invalid statement")
			}
		})
	}
}

func TestParseStatementRejectsUnknownFields(t *testing.T) {
	device, subkey := newKey(t), newKey(t)
	payload, err := testStatement(t, device, subkey).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(payload, []byte(`"event":`), []byte(`"evenT":`), 1)
	if _, err := ParseStatement(tampered); err == nil {
		t.Fatal("ParseStatement accepted an unknown field")
	}
}

func TestSignAndOpen(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	env, err := Sign(key, PayloadType, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if env.Signatures[0].KeyID != Fingerprint(pub) {
		t.Fatalf("keyid = %s", env.Signatures[0].KeyID)
	}
	payload, err := Open(pub, env, PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != `{"a":1}` {
		t.Fatalf("payload = %s", payload)
	}
}

func TestOpenRejects(t *testing.T) {
	key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	env, err := Sign(key, PayloadType, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(Envelope) (ed25519.PublicKey, Envelope){
		"other key": func(e Envelope) (ed25519.PublicKey, Envelope) {
			return newKey(t).Public().(ed25519.PublicKey), e
		},
		"changed payload": func(e Envelope) (ed25519.PublicKey, Envelope) {
			e.Payload = base64.StdEncoding.EncodeToString([]byte(`{"a":2}`))
			return pub, e
		},
		"changed payload type": func(e Envelope) (ed25519.PublicKey, Envelope) {
			e.PayloadType = "application/json"
			return pub, e
		},
		"blank keyid": func(e Envelope) (ed25519.PublicKey, Envelope) {
			e.Signatures = []Signature{{KeyID: "", Sig: e.Signatures[0].Sig}}
			return pub, e
		},
		"keyid of another key": func(e Envelope) (ed25519.PublicKey, Envelope) {
			e.Signatures = []Signature{{KeyID: Fingerprint(newKey(t).Public().(ed25519.PublicKey)), Sig: e.Signatures[0].Sig}}
			return pub, e
		},
		"extra signature": func(e Envelope) (ed25519.PublicKey, Envelope) {
			e.Signatures = append([]Signature{}, e.Signatures[0], e.Signatures[0])
			return pub, e
		},
		"non-canonical base64": func(e Envelope) (ed25519.PublicKey, Envelope) {
			e.Payload = base64.URLEncoding.EncodeToString([]byte(`{"a":1}`)) + "\n"
			return pub, e
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			k, e := mutate(env)
			if _, err := Open(k, e, PayloadType); err == nil {
				t.Fatal("Open accepted a bad envelope")
			}
		})
	}
}

func TestDigestIsStableAndCoversSignature(t *testing.T) {
	key := newKey(t)
	env, err := Sign(key, PayloadType, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := DigestOf(env)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Envelope
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	d2, err := DigestOf(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatal("digest changed across a JSON round trip")
	}
	decoded.Signatures[0].KeyID = "other"
	d3, err := DigestOf(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if d1 == d3 {
		t.Fatal("digest does not cover the signature block")
	}
	parsed, err := ParseDigest(d1.String())
	if err != nil || parsed != d1 {
		t.Fatalf("ParseDigest round trip failed: %v", err)
	}
	leaf := LeafData(d1)
	if len(leaf) != 33 || leaf[0] != LeafTypeAction || !bytes.Equal(leaf[1:], d1[:]) {
		t.Fatalf("leaf = %x", leaf)
	}
}

func TestCertifyAndVerify(t *testing.T) {
	device, subkey := newKey(t), newKey(t)
	env, err := Certify(device, SessionClaims{Session: "sess-1", Org: "local"}, subkey.Public().(ed25519.PublicKey), testNow, testNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ck, err := VerifyCert(env)
	if err != nil {
		t.Fatal(err)
	}
	if !ck.Device.Equal(device.Public()) || !ck.Subkey.Equal(subkey.Public()) || ck.Cert.Session != "sess-1" {
		t.Fatalf("unexpected certified key %+v", ck.Cert)
	}
}

func TestVerifyCertRejects(t *testing.T) {
	device, subkey := newKey(t), newKey(t)
	sub := subkey.Public().(ed25519.PublicKey)

	if _, err := Certify(device, SessionClaims{Session: "sess-1", Org: "local"}, sub, testNow, testNow.Add(MaxSessionTTL+time.Minute)); err == nil {
		t.Fatal("Certify accepted a TTL over the maximum")
	}

	env, err := Certify(device, SessionClaims{Session: "sess-1", Org: "local"}, sub, testNow, testNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(string(payload), `"sess-1"`, `"sess-2"`, 1)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(forged))
	if _, err := VerifyCert(env); err == nil {
		t.Fatal("VerifyCert accepted a modified certificate")
	}
}

func TestNewID(t *testing.T) {
	id, err := NewID(testNow, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateID(id); err != nil {
		t.Fatalf("ValidateID(%s): %v", id, err)
	}
	later, err := NewID(testNow.Add(time.Millisecond), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if later <= id {
		t.Fatalf("ids are not time ordered: %s then %s", id, later)
	}
	if err := ValidateID("rcpt_short"); err == nil {
		t.Fatal("ValidateID accepted a short id")
	}
}

func TestNewIDFailsWithoutRandomness(t *testing.T) {
	_, err := NewID(testNow, failingReader{})
	if err == nil {
		t.Fatal("NewID succeeded without randomness")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestBundleRoundTripAndStrictness(t *testing.T) {
	key := newKey(t)
	env, err := Sign(key, PayloadType, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	b := Bundle{Envelope: env, Log: LogProof{Index: 0, Checkpoint: "origin\n1\nAAAA\n", Inclusion: [][]byte{}}}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBundle(raw); err != nil {
		t.Fatal(err)
	}

	renamed := bytes.Replace(raw, []byte(`"index"`), []byte(`"indey"`), 1)
	if _, err := ParseBundle(renamed); err == nil {
		t.Fatal("ParseBundle accepted an unknown field")
	}
	trailing := append(append([]byte{}, raw...), []byte("{}")...)
	if _, err := ParseBundle(trailing); err == nil {
		t.Fatal("ParseBundle accepted trailing data")
	}
	upper := bytes.Replace(raw, []byte(`"index": 0`), []byte(`"index": 00`), 1)
	if _, err := ParseBundle(upper); err == nil {
		t.Fatal("ParseBundle accepted a non-canonical number")
	}
}

func TestSessionCertLifetimeDoesNotOverflow(t *testing.T) {
	for name, c := range map[string]SessionCert{
		"ends at the largest time":    {Session: "s", Org: "o", NotBefore: 0, NotAfter: math.MaxInt64},
		"starts at the smallest time": {Session: "s", Org: "o", NotBefore: math.MinInt64, NotAfter: 1},
		"a huge span past zero":       {Session: "s", Org: "o", NotBefore: 1, NotAfter: math.MaxInt64 / 2},
	} {
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := SessionCert{Session: "s", Org: "o", NotBefore: testNow.UnixMilli(), NotAfter: testNow.Add(MaxSessionTTL).UnixMilli()}
	if err := ok.validate(); err != nil {
		t.Fatalf("a maximal lifetime: %v", err)
	}
}
