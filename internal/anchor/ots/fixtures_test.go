package ots

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated proofs in ../testdata")

const (
	blockHeight     = 100_000
	fixtureCalendar = "https://fixtures.calendar.example"
)

var unknownNotary = [8]byte{'e', 'u', 't', 'h', 'y', 'n', 'e', '!'}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func blockTxids(t *testing.T) [][]byte {
	t.Helper()
	var out [][]byte
	for _, line := range strings.Fields(string(fixture(t, "block-100000.txids"))) {
		id, err := hex.DecodeString(line)
		if err != nil || len(id) != sha256.Size {
			t.Fatalf("txid %q: %v", line, err)
		}
		for i, j := 0, len(id)-1; i < j; i, j = i+1, j-1 {
			id[i], id[j] = id[j], id[i]
		}
		out = append(out, id)
	}
	return out
}

func doubleSHA256(b []byte) []byte {
	first := sha256.Sum256(b)
	second := sha256.Sum256(first[:])
	return second[:]
}

func do(t *testing.T, stamp *Timestamp, op Op) *Timestamp {
	t.Helper()
	next, err := stamp.Do(op)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func blockProof(t *testing.T, wrongSibling bool) *File {
	t.Helper()
	tx := fixture(t, "block-100000-tx2.bin")
	sum := sha256.Sum256(tx)
	f, err := NewFile(OpSHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	node := do(t, f.Timestamp, SHA256())
	level, index := blockTxids(t), 2
	if !bytes.Equal(node.Msg, level[index]) {
		t.Fatal("the transaction does not hash to its txid")
	}
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		sibling := bytes.Clone(level[index^1])
		if wrongSibling {
			sibling[0] ^= 0x01
			wrongSibling = false
		}
		op := Append(sibling)
		if index%2 == 1 {
			op = Prepend(sibling)
		}
		node = do(t, node, op)
		node = do(t, node, SHA256())
		node = do(t, node, SHA256())
		var next [][]byte
		for i := 0; i < len(level); i += 2 {
			next = append(next, doubleSHA256(append(bytes.Clone(level[i]), level[i+1]...)))
		}
		level, index = next, index/2
	}
	node.Attest(Bitcoin(blockHeight))
	return f
}

func otherChainsProof(t *testing.T) *File {
	t.Helper()
	f := blockProof(t, false)
	for _, branch := range []struct {
		salt string
		att  Attestation
	}{
		{"litecoin fixture", Attestation{Tag: TagLitecoin, Height: 2_500_000}},
		{"ethereum fixture", Attestation{Tag: TagEthereum, Height: 18_000_000}},
		{"calendar fixture", Pending(fixtureCalendar)},
	} {
		salted := do(t, f.Timestamp, Append([]byte(branch.salt)))
		do(t, salted, SHA256()).Attest(branch.att)
	}
	return f
}

func unknownNotaryProof(t *testing.T) *File {
	t.Helper()
	sum := sha256.Sum256(fixture(t, "unknown-notary.txt"))
	f, err := NewFile(OpSHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	pending := do(t, f.Timestamp, Append([]byte{0x01}))
	do(t, pending, SHA256()).Attest(Pending(fixtureCalendar))
	unknown := do(t, f.Timestamp, Append([]byte{0x02}))
	do(t, unknown, SHA256()).Attest(Attestation{Tag: unknownNotary, Payload: []byte("fixture notary")})
	return f
}

func TestGeneratedFixturesRebuildFromPublicData(t *testing.T) {
	for name, build := range map[string]func(*testing.T) *File{
		"block-100000-tx2.bin.ots":               func(t *testing.T) *File { return blockProof(t, false) },
		"block-100000-tx2-wrong-sibling.bin.ots": func(t *testing.T) *File { return blockProof(t, true) },
		"block-100000-tx2-other-chains.bin.ots":  otherChainsProof,
		"unknown-notary.txt.ots":                 unknownNotaryProof,
	} {
		raw, err := build(t).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("..", "testdata", name)
		if *update {
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if !bytes.Equal(fixture(t, name), raw) {
			t.Errorf("%s differs from the proof rebuilt from the public block data: run go test ./internal/anchor/ots -run TestGeneratedFixtures -update", name)
		}
	}
}
