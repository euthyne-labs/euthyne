package ots

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pendingBytes(t *testing.T, uri string) []byte {
	t.Helper()
	if len(uri) > 126 {
		t.Fatalf("test URI %q needs multi-byte lengths", uri)
	}
	return append(append(unhex(t, "83dfe30d2ef90c8e"), byte(len(uri)+1), byte(len(uri))), uri...)
}

func roundTrip(t *testing.T, stamp *Timestamp, want []byte) {
	t.Helper()
	got, err := stamp.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("serialized\n%x\nwant\n%x", got, want)
	}
	parsed, err := ParseTimestamp(want, stamp.Msg)
	if err != nil {
		t.Fatal(err)
	}
	again, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(again, want) {
		t.Fatalf("re-serialized %x, %v", again, err)
	}
}

func TestTimestampSerializationVectors(t *testing.T) {
	stamp, err := New([]byte("checkpoint"))
	if err != nil {
		t.Fatal(err)
	}
	stamp.Attest(Pending("https://b.example"))
	roundTrip(t, stamp, append([]byte{0x00}, pendingBytes(t, "https://b.example")...))

	stamp.Attest(Pending("https://a.example"))
	roundTrip(t, stamp, bytes.Join([][]byte{{0xff, 0x00}, pendingBytes(t, "https://a.example"), {0x00}, pendingBytes(t, "https://b.example")}, nil))

	stamp.Attest(Pending("https://c.example"))
	roundTrip(t, stamp, bytes.Join([][]byte{
		{0xff, 0x00}, pendingBytes(t, "https://a.example"),
		{0xff, 0x00}, pendingBytes(t, "https://b.example"),
		{0x00}, pendingBytes(t, "https://c.example"),
	}, nil))

	child, err := stamp.Do(SHA256())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stamp.MarshalBinary(); err == nil {
		t.Fatal("a timestamp with an empty branch serialized")
	}
	child.Attest(Pending("https://d.example"))
	roundTrip(t, stamp, bytes.Join([][]byte{
		{0xff, 0x00}, pendingBytes(t, "https://a.example"),
		{0xff, 0x00}, pendingBytes(t, "https://b.example"),
		{0xff, 0x00}, pendingBytes(t, "https://c.example"),
		{0x08, 0x00}, pendingBytes(t, "https://d.example"),
	}, nil))
}

func TestFileSerializationVector(t *testing.T) {
	digest := sha256.Sum256([]byte("euthyne"))
	f, err := NewFile(OpSHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	f.Timestamp.Attest(Pending("https://a.example"))
	want := bytes.Join([][]byte{
		[]byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"),
		{0x01, 0x08},
		digest[:],
		{0x00}, pendingBytes(t, "https://a.example"),
	}, nil)
	got, err := f.MarshalBinary()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("serialized %x, %v", got, err)
	}
	parsed, err := ParseFile(want)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.HashOp != OpSHA256 || !bytes.Equal(parsed.Digest(), digest[:]) || len(parsed.Timestamp.Attestations) != 1 || parsed.Timestamp.Attestations[0].URI != "https://a.example" {
		t.Fatalf("parsed %+v", parsed.Timestamp)
	}
}

func TestFileDeserializationFailures(t *testing.T) {
	header := "\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
	digest := sha256.Sum256([]byte("euthyne"))
	valid := header + "\x01\x08" + string(digest[:]) + "\x00" + string(pendingBytes(t, "https://a.example"))
	wrongMagic := []byte(header)
	wrongMagic[3] ^= 0x20
	cases := map[string]struct {
		raw  string
		want error
	}{
		"empty":            {"", ErrBadMagic},
		"wrong magic":      {string(wrongMagic) + "\x01", ErrBadMagic},
		"major version 0":  {header + "\x00", nil},
		"major version 2":  {header + "\x02\x08" + string(digest[:]), nil},
		"unknown file op":  {header + "\x01\x42" + string(digest[:]), nil},
		"invalid opcode":   {header + "\x01\x08" + string(digest[:]) + "\x42\x00" + string(pendingBytes(t, "https://a.example")), nil},
		"trailing garbage": {valid + "more", ErrTrailingBytes},
		"truncated":        {valid[:len(valid)-1], ErrTruncated},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseFile([]byte(tc.raw))
			if err == nil {
				t.Fatal("parsed")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if _, err := ParseFile([]byte(valid)); err != nil {
		t.Fatalf("valid file rejected: %v", err)
	}
}

func TestOpVectors(t *testing.T) {
	apply := func(op Op, msg []byte) []byte {
		t.Helper()
		out, err := op.Apply(msg)
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		return out
	}
	if got := apply(Append([]byte("-tail")), []byte("head")); string(got) != "head-tail" {
		t.Fatalf("append = %q", got)
	}
	if got := apply(Prepend([]byte("head-")), []byte("tail")); string(got) != "head-tail" {
		t.Fatalf("prepend = %q", got)
	}
	if got := apply(Op{Tag: OpReverse}, []byte("abc")); string(got) != "cba" {
		t.Fatalf("reverse = %q", got)
	}
	for msg, want := range map[string]string{"\x00": "00", "\x0f\xf0": "0ff0"} {
		if got := apply(Op{Tag: OpHexlify}, []byte(msg)); string(got) != want {
			t.Fatalf("hexlify = %q", got)
		}
	}
	digests := []struct {
		op   byte
		msg  string
		want string
	}{
		{OpSHA256, "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{OpSHA256, "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{OpSHA1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"},
		{OpRIPEMD160, "", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
		{OpKeccak256, "", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"},
		{OpKeccak256, "abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"},
	}
	for _, d := range digests {
		if got := hex.EncodeToString(apply(Op{Tag: d.op}, []byte(d.msg))); got != d.want {
			t.Fatalf("%s(%q) = %s", Op{Tag: d.op}, d.msg, got)
		}
	}
	apply(Append([]byte("x")), bytes.Repeat([]byte("x"), 4095))
	apply(Op{Tag: OpHexlify}, bytes.Repeat([]byte("x"), 2048))
	for name, tc := range map[string]struct {
		op  Op
		msg []byte
	}{
		"append result over 4096":  {Append([]byte("x")), bytes.Repeat([]byte("x"), 4096)},
		"prepend result over 4096": {Prepend([]byte("x")), bytes.Repeat([]byte("x"), 4096)},
		"empty append argument":    {Append(nil), []byte("x")},
		"argument over 4096":       {Append(bytes.Repeat([]byte("x"), 4097)), []byte("x")},
		"hexlify over 2048":        {Op{Tag: OpHexlify}, bytes.Repeat([]byte("x"), 2049)},
		"hexlify empty":            {Op{Tag: OpHexlify}, nil},
		"reverse empty":            {Op{Tag: OpReverse}, nil},
		"unknown op":               {Op{Tag: 0x42}, []byte("x")},
	} {
		if _, err := tc.op.Apply(tc.msg); err == nil {
			t.Fatalf("%s: applied", name)
		}
	}
	if compareOps(Op{Tag: OpSHA1}, Op{Tag: OpRIPEMD160}) >= 0 {
		t.Fatal("sha1 must sort before ripemd160")
	}
}

func TestAttestationVectors(t *testing.T) {
	parse := func(raw []byte) (Attestation, error) {
		r := &reader{buf: raw}
		a, err := r.attestation()
		if err == nil && r.pos != len(raw) {
			err = ErrTrailingBytes
		}
		return a, err
	}
	unknown := append([]byte("euthyne!"), append([]byte{0x0e}, "fixture notary"...)...)
	a, err := parse(unknown)
	if err != nil || a.Tag != [8]byte([]byte("euthyne!")) || string(a.Payload) != "fixture notary" {
		t.Fatalf("unknown attestation %+v, %v", a, err)
	}
	var w writer
	w.attestation(a)
	if !bytes.Equal(w.buf, unknown) {
		t.Fatalf("unknown attestation re-serialized as %x", w.buf)
	}
	w = writer{}
	w.attestation(Pending("https://a.example"))
	if !bytes.Equal(w.buf, pendingBytes(t, "https://a.example")) {
		t.Fatalf("pending serialized as %x", w.buf)
	}
	w = writer{}
	w.attestation(Bitcoin(300))
	if !bytes.Equal(w.buf, unhex(t, "0588960d73d71901"+"02"+"ac02")) {
		t.Fatalf("block attestation serialized as %x", w.buf)
	}
	ok := append(unhex(t, "83dfe30d2ef90c8e"+"ea07"+"e807"), bytes.Repeat([]byte("u"), 1000)...)
	if _, err := parse(ok); err != nil {
		t.Fatalf("1000 byte URI rejected: %v", err)
	}
	for name, raw := range map[string][]byte{
		"unknown payload over 8192": append([]byte("euthyne!"+"\x81\x40"), bytes.Repeat([]byte("u"), 8193)...),
		"pending payload over 8192": append(unhex(t, "83dfe30d2ef90c8e"+"8140"), bytes.Repeat([]byte("u"), 8193)...),
		"illegal URI character":     append(unhex(t, "83dfe30d2ef90c8e"+"0a"+"09"), "https://%"...),
		"URI over 1000 bytes":       append(unhex(t, "83dfe30d2ef90c8e"+"eb07"+"e907"), bytes.Repeat([]byte("u"), 1001)...),
		"pending trailing garbage":  append(unhex(t, "83dfe30d2ef90c8e"+"0b"+"09"), "https://ax"...),
		"height trailing garbage":   unhex(t, "0588960d73d71901"+"02"+"00"+"ff"),
	} {
		if _, err := parse(raw); err == nil {
			t.Fatalf("%s: parsed", name)
		}
	}
	if compareAttestations(Bitcoin(1), Pending("")) >= 0 {
		t.Fatal("block attestations must sort before pending ones")
	}
	if compareAttestations(Attestation{Tag: [8]byte([]byte("notary-a"))}, Attestation{Tag: [8]byte([]byte("notary-b"))}) >= 0 {
		t.Fatal("unknown attestations must sort by tag")
	}
}

func TestDeserializationLimits(t *testing.T) {
	appendThenPending := append([]byte{0xf0, 0x01, 0x00, 0x00}, pendingBytes(t, "https://a.example")...)
	if _, err := ParseTimestamp(appendThenPending, bytes.Repeat([]byte("x"), 4095)); err != nil {
		t.Fatalf("4096 byte result rejected: %v", err)
	}
	if _, err := ParseTimestamp(appendThenPending, bytes.Repeat([]byte("x"), 4096)); err == nil {
		t.Fatal("4097 byte result accepted")
	}
	nested := func(n int) []byte {
		return append(append(bytes.Repeat([]byte{0x08}, n), 0x00), pendingBytes(t, "https://a.example")...)
	}
	if _, err := ParseTimestamp(nested(256), nil); err == nil {
		t.Fatal("256 nested operations accepted")
	}
	if _, err := ParseTimestamp(nested(255), nil); err != nil {
		t.Fatalf("255 nested operations rejected: %v", err)
	}
}

func TestMerge(t *testing.T) {
	a, _ := New([]byte("a"))
	b, _ := New([]byte("b"))
	if err := a.Merge(b); err == nil {
		t.Fatal("merged timestamps for different messages")
	}
	t1, _ := New([]byte("a"))
	t2, _ := New([]byte("a"))
	t2.Attest(Pending("https://a.example"))
	branch, err := t2.Do(Append([]byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	branch.Attest(Bitcoin(7))
	if err := t1.Merge(t2); err != nil {
		t.Fatal(err)
	}
	if err := t1.Merge(t2); err != nil {
		t.Fatal(err)
	}
	got, _ := t1.MarshalBinary()
	want, _ := t2.MarshalBinary()
	if !bytes.Equal(got, want) {
		t.Fatalf("merge is not idempotent: %x vs %x", got, want)
	}
	all := t1.All()
	if len(all) != 2 || string(all[1].Msg) != "ax" || all[1].Attestation.Height != 7 {
		t.Fatalf("attestations %+v", all)
	}
}

func readFixtureProof(t *testing.T, proof, content string) (*File, []byte, []byte) {
	t.Helper()
	raw := fixture(t, proof)
	f, err := ParseFile(raw)
	if err != nil {
		t.Fatalf("%s: %v", proof, err)
	}
	return f, raw, fixture(t, content)
}

func TestFixtureProofs(t *testing.T) {
	calendars := []string{
		"https://alice.btc.calendar.opentimestamps.org",
		"https://bob.btc.calendar.opentimestamps.org",
		"https://btc.calendar.catallaxy.com",
		"https://finney.calendar.eternitywall.com",
	}
	cases := []struct {
		proof, content string
		pending        []string
		blocks         []uint64
		other          int
	}{
		{"block-100000-tx2.bin.ots", "block-100000-tx2.bin", nil, []uint64{blockHeight}, 0},
		{"block-100000-tx2-wrong-sibling.bin.ots", "block-100000-tx2.bin", nil, []uint64{blockHeight}, 0},
		{"block-100000-tx2-other-chains.bin.ots", "block-100000-tx2.bin", []string{fixtureCalendar}, []uint64{blockHeight}, 2},
		{"unknown-notary.txt.ots", "unknown-notary.txt", []string{fixtureCalendar}, nil, 1},
		{"calendars.txt.ots", "calendars.txt", calendars, nil, 0},
	}
	for _, tc := range cases {
		t.Run(tc.proof, func(t *testing.T) {
			f, raw, content := readFixtureProof(t, tc.proof, tc.content)
			sum := sha256.Sum256(content)
			if f.HashOp != OpSHA256 || !bytes.Equal(f.Digest(), sum[:]) {
				t.Fatal("file digest is not the sha256 of the timestamped file")
			}
			again, err := f.MarshalBinary()
			if err != nil || !bytes.Equal(again, raw) {
				t.Fatalf("round trip changed the proof: %v", err)
			}
			var pending []string
			var blocks []uint64
			other := 0
			for _, a := range f.Timestamp.All() {
				switch {
				case a.Attestation.IsPending():
					pending = append(pending, a.Attestation.URI)
				case a.Attestation.IsBitcoin():
					blocks = append(blocks, a.Attestation.Height)
				default:
					other++
				}
			}
			slices.Sort(pending)
			if !slices.Equal(pending, tc.pending) || !slices.Equal(blocks, tc.blocks) || other != tc.other {
				t.Fatalf("pending %v blocks %v other %d", pending, blocks, other)
			}
		})
	}
}

func TestBlockHeaderCheck(t *testing.T) {
	h, err := ParseHeaderHex(string(fixture(t, "block-100000.header")))
	if err != nil {
		t.Fatal(err)
	}
	if got := h.Hash(); got != "000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506" {
		t.Fatalf("block hash %s", got)
	}
	if got := h.Time().Unix(); got != 1293623863 {
		t.Fatalf("block time %d", got)
	}
	if got := hex.EncodeToString(h.MerkleRoot()); got != "6657a9252aacd5c0b2940996ecff952228c3067cc38d4885efb5a4ac4247e9f3" {
		t.Fatalf("merkle root %s", got)
	}
	good, _, _ := readFixtureProof(t, "block-100000-tx2.bin.ots", "block-100000-tx2.bin")
	att := good.Timestamp.All()[0]
	if err := att.Attestation.VerifyHeader(att.Msg, h); err != nil {
		t.Fatalf("transaction 2 against block 100000: %v", err)
	}
	bad, _, _ := readFixtureProof(t, "block-100000-tx2-wrong-sibling.bin.ots", "block-100000-tx2.bin")
	att = bad.Timestamp.All()[0]
	if err := att.Attestation.VerifyHeader(att.Msg, h); err == nil {
		t.Fatal("a proof with a wrong merkle sibling matched block 100000")
	}
	if err := Pending("x").VerifyHeader(att.Msg, h); err == nil {
		t.Fatal("a pending attestation was checked against a header")
	}
	if err := (Attestation{Tag: TagLitecoin, Height: 1}).VerifyHeader(att.Msg, h); err == nil {
		t.Fatal("a litecoin attestation was checked against a bitcoin header")
	}
	if _, err := ParseHeader(make([]byte, 79)); err == nil {
		t.Fatal("short header accepted")
	}
}
