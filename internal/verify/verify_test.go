package verify

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

const testOrigin = "test.euthyne.local/log"

var testNow = time.UnixMilli(1760000000000).UTC()

type fixture struct {
	device ed25519.PrivateKey
	subkey ed25519.PrivateKey
	signer note.Signer
	logKey note.Verifier
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	_, device, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, subkey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	skey, vkey, err := note.GenerateKey(rand.Reader, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{device: device, subkey: subkey, signer: signer, logKey: verifier}
}

func (f fixture) action(t *testing.T) receipt.Action {
	t.Helper()
	cert, err := receipt.Certify(f.device, receipt.SessionClaims{Session: "sess-1", Org: "local", Human: "euthyne:usr_01K9TEST0001"}, f.subkey.Public().(ed25519.PublicKey), testNow, testNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return receipt.Action{
		ID:      "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W",
		Time:    testNow.Add(time.Minute).UnixMilli(),
		Org:     "local",
		Human:   "euthyne:usr_01K9TEST0001",
		Device:  receipt.Fingerprint(f.device.Public().(ed25519.PublicKey)),
		Harness: receipt.Harness{Name: "claude-code"},
		Model:   receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown},
		Session: receipt.Session{ID: "sess-1", Seq: 1, Cert: cert},
		Event:   "PostToolUse",
		Tool:    &receipt.Tool{Name: "Bash", Outcome: receipt.OutcomeOK},
		SaltKey: receipt.SaltKey{ID: "f1304f42bd63bff3", Epoch: 1},
	}
}

func (f fixture) envelope(t *testing.T, a receipt.Action, key ed25519.PrivateKey) receipt.Envelope {
	t.Helper()
	subject := []receipt.Subject{receipt.Commit(make([]byte, 32), a.ID, "hook_payload", []byte("{}"))}
	payload, err := receipt.NewStatement(subject, a).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env, err := receipt.Sign(key, receipt.PayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func (f fixture) bundle(t *testing.T, env receipt.Envelope) []byte {
	t.Helper()
	d, err := receipt.DigestOf(env)
	if err != nil {
		t.Fatal(err)
	}
	h := rfc6962.DefaultHasher
	l0 := h.HashLeaf([]byte("other entry 0"))
	l1 := h.HashLeaf(receipt.LeafData(d))
	l2 := h.HashLeaf([]byte("other entry 2"))
	root := h.HashChildren(h.HashChildren(l0, l1), l2)
	cp := log.Checkpoint{Origin: testOrigin, Size: 3, Hash: root}.Marshal()
	signed, err := note.Sign(&note.Note{Text: string(cp)}, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	b := receipt.Bundle{
		Envelope: env,
		Log:      receipt.LogProof{Index: 1, Checkpoint: string(signed), Inclusion: [][]byte{l0, l2}},
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func statuses(r Report) string {
	var parts []string
	for _, c := range r.Checks {
		parts = append(parts, c.Name+"="+string(c.Status))
	}
	return strings.Join(parts, ", ")
}

func TestGenuineBundle(t *testing.T) {
	f := newFixture(t)
	raw := f.bundle(t, f.envelope(t, f.action(t), f.subkey))
	r := Bundle(raw, f.logKey, Options{})
	if !r.Genuine() {
		t.Fatalf("genuine bundle rejected: %s", statuses(r))
	}
	if len(r.Checks) != 7 || r.Anchor == nil || r.Anchor.Status != Pending {
		t.Fatalf("got %d checks: %s", len(r.Checks), statuses(r))
	}
	if r.Receipt == nil || r.Receipt.Statement.Predicate.ID != "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W" {
		t.Fatal("report lacks the receipt")
	}
	if r.Log == nil || r.Log.Index != 1 || r.Log.Size != 3 || r.Log.Origin != testOrigin {
		t.Fatalf("unexpected log result %+v", r.Log)
	}
}

func TestEveryFlippedBitIsCaught(t *testing.T) {
	f := newFixture(t)
	raw := f.bundle(t, f.envelope(t, f.action(t), f.subkey))
	for _, mask := range []byte{0x01, 0x20} {
		for i := range raw {
			flipped := append([]byte{}, raw...)
			flipped[i] ^= mask
			if r := Bundle(flipped, f.logKey, Options{}); r.Genuine() {
				t.Fatalf("byte %d xor %#x still verifies (%q)", i, mask, raw[max(0, i-20):min(len(raw), i+20)])
			}
		}
	}
}

func TestRejections(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)

	cases := map[string]struct {
		raw    func() []byte
		key    note.Verifier
		failed string
	}{
		"signed by another key": {
			raw:    func() []byte { return f.bundle(t, f.envelope(t, f.action(t), other.subkey)) },
			key:    f.logKey,
			failed: CheckSignature,
		},
		"device mismatch": {
			raw: func() []byte {
				a := f.action(t)
				a.Device = receipt.Fingerprint(other.device.Public().(ed25519.PublicKey))
				return f.bundle(t, f.envelope(t, a, f.subkey))
			},
			key:    f.logKey,
			failed: CheckSessionKey,
		},
		"session mismatch": {
			raw: func() []byte {
				a := f.action(t)
				a.Session.ID = "sess-2"
				return f.bundle(t, f.envelope(t, a, f.subkey))
			},
			key:    f.logKey,
			failed: CheckSessionKey,
		},
		"org not bound by the device": {
			raw: func() []byte {
				a := f.action(t)
				a.Org = "victim-org"
				return f.bundle(t, f.envelope(t, a, f.subkey))
			},
			key:    f.logKey,
			failed: CheckSessionKey,
		},
		"human not bound by the device": {
			raw: func() []byte {
				a := f.action(t)
				a.Human = "github:999"
				return f.bundle(t, f.envelope(t, a, f.subkey))
			},
			key:    f.logKey,
			failed: CheckSessionKey,
		},
		"backdated before the session key": {
			raw: func() []byte {
				a := f.action(t)
				a.Time = testNow.Add(-time.Hour).UnixMilli()
				return f.bundle(t, f.envelope(t, a, f.subkey))
			},
			key:    f.logKey,
			failed: CheckSessionKey,
		},
		"outside key validity": {
			raw: func() []byte {
				a := f.action(t)
				a.Time = testNow.Add(2 * time.Hour).UnixMilli()
				return f.bundle(t, f.envelope(t, a, f.subkey))
			},
			key:    f.logKey,
			failed: CheckSessionKey,
		},
		"checkpoint from another log": {
			raw:    func() []byte { return f.bundle(t, f.envelope(t, f.action(t), f.subkey)) },
			key:    other.logKey,
			failed: CheckInclusion,
		},
		"not json": {
			raw:    func() []byte { return []byte("not json") },
			key:    f.logKey,
			failed: CheckFormat,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := Bundle(tc.raw(), tc.key, Options{})
			if r.Genuine() {
				t.Fatal("bundle verified")
			}
			for _, c := range r.Checks {
				if c.Status == Fail && c.Name != tc.failed {
					t.Fatalf("first failure %q, want %q (%s)", c.Name, tc.failed, statuses(r))
				}
				if c.Status == Fail {
					return
				}
			}
			t.Fatalf("no failing check: %s", statuses(r))
		})
	}
}

func TestEnvelope(t *testing.T) {
	f := newFixture(t)
	env := f.envelope(t, f.action(t), f.subkey)
	got, err := Envelope(env)
	if err != nil {
		t.Fatal(err)
	}
	want, err := receipt.DigestOf(env)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest != want {
		t.Fatal("digest mismatch")
	}

	forged := f.envelope(t, f.action(t), newFixture(t).subkey)
	if _, err := Envelope(forged); err == nil || !strings.Contains(err.Error(), CheckSignature) {
		t.Fatalf("forged envelope: err = %v", err)
	}
}

func TestConsistencyWithSeenCheckpoints(t *testing.T) {
	f := newFixture(t)
	raw := f.bundle(t, f.envelope(t, f.action(t), f.subkey))
	first := Bundle(raw, f.logKey, Options{})
	if !first.Genuine() || first.Log == nil {
		t.Fatalf("baseline: %s", statuses(first))
	}
	consistency := func(r Report) Check {
		for _, c := range r.Checks {
			if c.Name == CheckConsistency {
				return c
			}
		}
		t.Fatal("no consistency check")
		return Check{}
	}
	if c := consistency(first); c.Status != Unchecked {
		t.Fatalf("unseen checkpoint size: %+v", c)
	}

	same := Bundle(raw, f.logKey, Options{Known: map[uint64][]byte{first.Log.Size: first.Log.Root}})
	if c := consistency(same); !same.Genuine() || c.Status != Pass {
		t.Fatalf("seen checkpoint: %s", statuses(same))
	}

	forked := Bundle(raw, f.logKey, Options{Known: map[uint64][]byte{first.Log.Size: make([]byte, 32)}})
	if c := consistency(forked); forked.Genuine() || c.Status != Fail {
		t.Fatalf("checkpoint that differs from one seen at the same size: %s", statuses(forked))
	}
}

func TestNonCanonicalCheckpointSignatureIsCaught(t *testing.T) {
	f := newFixture(t)
	raw := f.bundle(t, f.envelope(t, f.action(t), f.subkey))
	b, err := receipt.ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	cp := b.Log.Checkpoint
	pad := strings.LastIndex(cp, "=")
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, cp[pad-1])
	b.Log.Checkpoint = cp[:pad-1] + string(alphabet[last^1]) + cp[pad:]
	tampered, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	r := Bundle(tampered, f.logKey, Options{})
	if r.Genuine() {
		t.Fatal("a checkpoint signature with altered padding bits still verifies")
	}
}

func TestAnchorPassesOnlyAgainstACheckedHeader(t *testing.T) {
	f := newFixture(t)
	b, err := receipt.ParseBundle(f.bundle(t, f.envelope(t, f.action(t), f.subkey)))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(b.Log.Checkpoint))
	proof, err := ots.NewFile(ots.OpSHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	tip, err := proof.Timestamp.Do(ots.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	tip.Attest(ots.Bitcoin(800_000))
	encoded, err := proof.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	b.Anchor = &receipt.AnchorProof{Checkpoint: b.Log.Checkpoint, Inclusion: b.Log.Inclusion, OTS: encoded}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var good, other ots.Header
	copy(good[36:68], tip.Msg)
	other[36] = 1
	for name, tc := range map[string]struct {
		headers HeaderFunc
		want    Status
	}{
		"offline":                 {nil, Unchecked},
		"sources disagree":        {func(uint64) ([]byte, error) { return nil, errors.New("block header sources disagree on block 800000") }, Unchecked},
		"sources unreachable":     {func(uint64) ([]byte, error) { return nil, errors.New("dial tcp: connection refused") }, Unchecked},
		"malformed header":        {func(uint64) ([]byte, error) { return good[:79], nil }, Unchecked},
		"another merkle root":     {func(uint64) ([]byte, error) { return other[:], nil }, Fail},
		"the block commits to it": {func(uint64) ([]byte, error) { return good[:], nil }, Pass},
	} {
		r := Bundle(raw, f.logKey, Options{Headers: tc.headers})
		if r.Anchor == nil && tc.want != Fail || r.Anchor != nil && r.Anchor.Status != tc.want {
			t.Errorf("%s: anchor %+v, want %s: %s", name, r.Anchor, tc.want, statuses(r))
		}
		if r.Genuine() == (tc.want == Fail) {
			t.Errorf("%s: genuine %v: %s", name, r.Genuine(), statuses(r))
		}
	}
}
