package mandate

import (
	"bytes"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestBase58InputIsBoundedBeforeDecoding(t *testing.T) {
	huge := "z" + strings.Repeat("2", 255<<10)
	start := time.Now()
	if _, err := decodeMultibase(huge); err == nil {
		t.Fatal("decoded 255 KiB of base58")
	}
	if _, err := ParseDIDKey("did:key:" + huge); err == nil {
		t.Fatal("parsed a 255 KiB did:key")
	}
	doc, err := decodeDocument([]byte(w3cUnsigned))
	if err != nil {
		t.Fatal(err)
	}
	doc["proof"] = map[string]any{"type": "DataIntegrityProof", "cryptosuite": Cryptosuite, "proofValue": huge}
	if _, err := VerifyDocument(doc); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("a 255 KiB proofValue: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("rejecting oversized base58 took %s", elapsed)
	}

	sig := bytes.Repeat([]byte{0xff}, ed25519.SignatureSize)
	if got, err := decodeMultibase(multibase(sig)); err != nil || !bytes.Equal(got, sig) {
		t.Fatalf("the longest signature encoding no longer decodes: %v", err)
	}
	if _, err := decodeBase58(strings.Repeat("z", 129)); err == nil {
		t.Fatal("decoded past the base58 cap")
	}
}
