package receipt

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func testCommitmentKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(i)
	}
	return k
}

func TestCommitMatchesVector(t *testing.T) {
	key := testCommitmentKey()
	id := "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W"

	salt := Salt(key, id, "tool_input")
	if got, want := hex.EncodeToString(salt), "f42b8fc6aa4654a2487d7d7d8e88a17f2f1d0f6fb2e57092d87d5942c31175cd"; got != want {
		t.Fatalf("salt = %s, want %s", got, want)
	}

	subject := Commit(key, id, "tool_input", []byte(`{"command":"ls"}`))
	if subject.Name != "tool_input" {
		t.Fatalf("subject name = %q", subject.Name)
	}
	if got, want := subject.Digest["sha256"], "643eedaabe495d67bcd17e6aa8bb6374738e3fb0bcb388da10baffdcc9038aa0"; got != want {
		t.Fatalf("commitment = %s, want %s", got, want)
	}
}

func TestRevealOpensOnlyOneField(t *testing.T) {
	key := testCommitmentKey()
	id := "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1W"
	value := []byte("npm test")

	subject := Commit(key, id, "tool_input", value)
	salt := Salt(key, id, "tool_input")
	if got := Commitment(salt, value); got != subject.Digest["sha256"] {
		t.Fatalf("reveal does not reopen the commitment")
	}
	if bytes.Equal(salt, Salt(key, id, "tool_response")) {
		t.Fatal("salts for different fields are equal")
	}
	if bytes.Equal(salt, Salt(key, "rcpt_01K7ZQ8V3M4N5P6Q7R8S9T0V1X", "tool_input")) {
		t.Fatal("salts for different receipts are equal")
	}
}

func TestSaltSeparatesReceiptAndField(t *testing.T) {
	key := testCommitmentKey()
	if bytes.Equal(Salt(key, "rcpt_a", "bc"), Salt(key, "rcpt_ab", "c")) {
		t.Fatal("concatenation is ambiguous")
	}
}

func TestCommitmentKeyID(t *testing.T) {
	if got, want := CommitmentKeyID(testCommitmentKey()), "f1304f42bd63bff3"; got != want {
		t.Fatalf("key id = %s, want %s", got, want)
	}
}
