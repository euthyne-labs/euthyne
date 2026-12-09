package verify

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/mod/sumdb/note"
)

func (f fixture) mandate(t *testing.T, key ed25519.PrivateKey, version int) mandate.Signed {
	t.Helper()
	pub := key.Public().(ed25519.PublicKey)
	c := mandate.Credential{
		Context:    []string{mandate.ContextVC, mandate.ContextMandate},
		Type:       []string{"VerifiableCredential", mandate.CredentialType},
		ID:         mandate.IDPrefix + "mdt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W",
		Issuer:     mandate.DIDKey(pub),
		ValidFrom:  testNow.Format(time.RFC3339),
		ValidUntil: testNow.Add(time.Hour).Format(time.RFC3339),
		CredentialSubject: mandate.Subject{
			ID:                 mandate.SessionPrefix + "sess-1",
			AgentKind:          mandate.AgentAutomatic,
			Harness:            mandate.Harness{Name: "claude-code", Surface: "cli"},
			Principal:          mandate.Principal{Human: "euthyne:usr_01K9TEST0001", Org: "local", Device: receipt.Fingerprint(f.device.Public().(ed25519.PublicKey))},
			PermissionMode:     mandate.Mode{Raw: "default", Normalized: "ask", Source: "hook"},
			Rules:              mandate.Rules{Allow: []string{"Bash(ls)"}, Ask: []string{}, Deny: []string{}, Verbatim: true},
			Scope:              []mandate.Scope{},
			MCPServers:         []mandate.MCPServer{},
			WorkingDirectories: []string{"."},
			Spend:              mandate.Spend{Merchants: []string{}, Categories: []string{}},
			Version:            version,
		},
	}
	if version > 1 {
		prev := strings.Repeat("ab", 32)
		c.CredentialSubject.Previous = &prev
	}
	signed, err := mandate.Sign(c, key, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (f fixture) bundleWithMandate(t *testing.T, env []byte, m mandate.Signed, mandateFirst bool) []byte {
	t.Helper()
	b, err := receipt.ParseBundle(env)
	if err != nil {
		t.Fatal(err)
	}
	d, err := receipt.DigestOf(b.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	mleaf, err := mandate.LeafData(m.Digest)
	if err != nil {
		t.Fatal(err)
	}
	h := rfc6962.DefaultHasher
	leaves := [][]byte{h.HashLeaf(mleaf), h.HashLeaf(receipt.LeafData(d)), h.HashLeaf([]byte("other entry 2"))}
	mIdx, rIdx := uint64(0), uint64(1)
	if !mandateFirst {
		leaves[0], leaves[1] = leaves[1], leaves[0]
		mIdx, rIdx = 1, 0
	}
	root := h.HashChildren(h.HashChildren(leaves[0], leaves[1]), leaves[2])
	cp := log.Checkpoint{Origin: testOrigin, Size: 3, Hash: root}.Marshal()
	signedCP, err := note.Sign(&note.Note{Text: string(cp)}, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	proofFor := func(i uint64) [][]byte { return [][]byte{leaves[1-i], leaves[2]} }
	b.Log = receipt.LogProof{Index: rIdx, Checkpoint: string(signedCP), Inclusion: proofFor(rIdx)}
	b.Mandate = &receipt.MandateProof{Credential: m.Raw, Log: receipt.LogProof{Index: mIdx, Checkpoint: string(signedCP), Inclusion: proofFor(mIdx)}}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMandateBinding(t *testing.T) {
	f := newFixture(t)
	m := f.mandate(t, f.subkey, 1)
	a := f.action(t)
	a.Mandate = &receipt.MandateRef{ID: m.Credential.ID, Digest: m.Digest, Version: 1}
	a.Check = &receipt.Check{Result: receipt.CheckIn, Rule: "Bash(ls)", Source: "rule_match"}
	env := f.envelope(t, a, f.subkey)
	plain := f.bundle(t, env)

	cases := map[string]struct {
		raw    []byte
		status Status
		detail string
	}{
		"logged before":    {f.bundleWithMandate(t, plain, m, true), Pass, "v1 logged at index 0 before the receipt at 1"},
		"logged after":     {f.bundleWithMandate(t, plain, m, false), Fail, "recorded after the action"},
		"missing":          {plain, Fail, "carries no mandate"},
		"digest mismatch":  {f.bundleWithMandate(t, plain, f.mandate(t, f.subkey, 2), true), Fail, "is not the"},
		"another issuer":   {f.bundleWithMandate(t, plain, f.mandate(t, f.device, 1), true), Fail, "digest"},
		"tampered mandate": {[]byte(strings.Replace(string(f.bundleWithMandate(t, plain, m, true)), `Bash(ls)`, `Bash(rm)`, 1)), Fail, "does not verify"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := Bundle(tc.raw, f.logKey, Options{})
			if !r.Genuine() {
				t.Fatalf("the receipt verdict depends on the mandate row: %s", statuses(r))
			}
			if r.Mandate == nil || r.Mandate.Check.Status != tc.status || !strings.Contains(r.Mandate.Check.Detail, tc.detail) {
				t.Fatalf("mandate row %+v, want %s containing %q", r.Mandate, tc.status, tc.detail)
			}
		})
	}

	old := f.action(t)
	r := Bundle(f.bundle(t, f.envelope(t, old, f.subkey)), f.logKey, Options{})
	if !r.Genuine() || r.Mandate.Check.Status != Skip {
		t.Fatalf("receipt without a mandate: %+v", r.Mandate)
	}
}
