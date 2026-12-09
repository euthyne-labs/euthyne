package ots

import (
	"bytes"
	"cmp"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/sha3"
)

const (
	OpSHA1      byte = 0x02
	OpRIPEMD160 byte = 0x03
	OpSHA256    byte = 0x08
	OpKeccak256 byte = 0x67
	OpAppend    byte = 0xf0
	OpPrepend   byte = 0xf1
	OpReverse   byte = 0xf2
	OpHexlify   byte = 0xf3
)

const (
	maxMsgLen     = 4096
	maxResultLen  = 4096
	maxPayloadLen = 8192
	maxURILen     = 1000
	maxDepth      = 256
	majorVersion  = 1
	uriChars      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:"
)

var magic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

var (
	TagPending  = [8]byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
	TagBitcoin  = [8]byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
	TagLitecoin = [8]byte{0x06, 0x86, 0x9a, 0x0d, 0x73, 0xd7, 0x1b, 0x45}
	TagEthereum = [8]byte{0x30, 0xfe, 0x80, 0x87, 0xb5, 0xc7, 0xea, 0xd7}
)

var (
	ErrBadMagic      = errors.New("not an OpenTimestamps proof")
	ErrTrailingBytes = errors.New("trailing bytes after the proof")
	ErrTruncated     = errors.New("proof is truncated")
)

type Op struct {
	Tag byte
	Arg []byte
}

func Append(arg []byte) Op  { return Op{Tag: OpAppend, Arg: arg} }
func Prepend(arg []byte) Op { return Op{Tag: OpPrepend, Arg: arg} }
func SHA256() Op            { return Op{Tag: OpSHA256} }

func hasArg(tag byte) bool { return tag == OpAppend || tag == OpPrepend }

func DigestLen(tag byte) int {
	switch tag {
	case OpSHA1, OpRIPEMD160:
		return 20
	case OpSHA256, OpKeccak256:
		return 32
	}
	return 0
}

func knownOp(tag byte) bool {
	return hasArg(tag) || DigestLen(tag) > 0 || tag == OpReverse || tag == OpHexlify
}

func (o Op) Apply(msg []byte) ([]byte, error) {
	if !knownOp(o.Tag) {
		return nil, fmt.Errorf("unknown operation 0x%02x", o.Tag)
	}
	if hasArg(o.Tag) && (len(o.Arg) == 0 || len(o.Arg) > maxResultLen) {
		return nil, fmt.Errorf("%s argument of %d bytes is out of range", o, len(o.Arg))
	}
	limit := maxMsgLen
	if o.Tag == OpHexlify {
		limit = maxResultLen / 2
	}
	if len(msg) > limit {
		return nil, fmt.Errorf("%s on a %d byte message exceeds the %d byte limit", o, len(msg), limit)
	}
	var out []byte
	switch o.Tag {
	case OpAppend:
		out = append(slices.Clip(msg), o.Arg...)
	case OpPrepend:
		out = append(slices.Clip(o.Arg), msg...)
	case OpReverse, OpHexlify:
		if len(msg) == 0 {
			return nil, fmt.Errorf("%s on an empty message", o)
		}
		if o.Tag == OpHexlify {
			out = []byte(hex.EncodeToString(msg))
		} else {
			out = slices.Clone(msg)
			slices.Reverse(out)
		}
	case OpSHA1:
		sum := sha1.Sum(msg)
		out = sum[:]
	case OpRIPEMD160:
		h := ripemd160.New()
		h.Write(msg)
		out = h.Sum(nil)
	case OpSHA256:
		sum := sha256.Sum256(msg)
		out = sum[:]
	case OpKeccak256:
		h := sha3.NewLegacyKeccak256()
		h.Write(msg)
		out = h.Sum(nil)
	}
	if len(out) > maxResultLen {
		return nil, fmt.Errorf("%s result of %d bytes exceeds the %d byte limit", o, len(out), maxResultLen)
	}
	return out, nil
}

func (o Op) String() string {
	names := map[byte]string{OpSHA1: "sha1", OpRIPEMD160: "ripemd160", OpSHA256: "sha256", OpKeccak256: "keccak256", OpAppend: "append", OpPrepend: "prepend", OpReverse: "reverse", OpHexlify: "hexlify"}
	name, ok := names[o.Tag]
	if !ok {
		name = fmt.Sprintf("op 0x%02x", o.Tag)
	}
	if hasArg(o.Tag) {
		return name + " " + hex.EncodeToString(o.Arg)
	}
	return name
}

func compareOps(a, b Op) int {
	return cmp.Or(cmp.Compare(a.Tag, b.Tag), bytes.Compare(a.Arg, b.Arg))
}

type Attestation struct {
	Tag     [8]byte
	URI     string
	Height  uint64
	Payload []byte
}

func Pending(uri string) Attestation    { return Attestation{Tag: TagPending, URI: uri} }
func Bitcoin(height uint64) Attestation { return Attestation{Tag: TagBitcoin, Height: height} }

func (a Attestation) IsPending() bool { return a.Tag == TagPending }
func (a Attestation) IsBitcoin() bool { return a.Tag == TagBitcoin }

func hasHeight(tag [8]byte) bool {
	return tag == TagBitcoin || tag == TagLitecoin || tag == TagEthereum
}

func (a Attestation) payload() []byte {
	var w writer
	switch {
	case a.Tag == TagPending:
		w.varBytes([]byte(a.URI))
	case hasHeight(a.Tag):
		w.varUint(a.Height)
	default:
		w.bytes(a.Payload)
	}
	return w.buf
}

func (a Attestation) String() string {
	switch {
	case a.Tag == TagPending:
		return "pending " + a.URI
	case a.Tag == TagBitcoin:
		return fmt.Sprintf("block header at height %d", a.Height)
	case hasHeight(a.Tag):
		return fmt.Sprintf("attestation %x at height %d", a.Tag, a.Height)
	}
	return fmt.Sprintf("unknown attestation %x", a.Tag)
}

func compareAttestations(a, b Attestation) int {
	if c := bytes.Compare(a.Tag[:], b.Tag[:]); c != 0 {
		return c
	}
	switch {
	case a.Tag == TagPending:
		return cmp.Compare(a.URI, b.URI)
	case hasHeight(a.Tag):
		return cmp.Compare(a.Height, b.Height)
	}
	return bytes.Compare(a.Payload, b.Payload)
}

type Timestamp struct {
	Msg          []byte
	Attestations []Attestation
	Ops          []Branch
}

type Branch struct {
	Op    Op
	Stamp *Timestamp
}

type Attested struct {
	Msg         []byte
	Attestation Attestation
}

func New(msg []byte) (*Timestamp, error) {
	if len(msg) > maxMsgLen {
		return nil, fmt.Errorf("message of %d bytes exceeds the %d byte limit", len(msg), maxMsgLen)
	}
	return &Timestamp{Msg: slices.Clone(msg)}, nil
}

func (t *Timestamp) Attest(a Attestation) {
	i, found := slices.BinarySearchFunc(t.Attestations, a, compareAttestations)
	if !found {
		t.Attestations = slices.Insert(t.Attestations, i, a)
	}
}

func (t *Timestamp) Do(op Op) (*Timestamp, error) {
	i, found := slices.BinarySearchFunc(t.Ops, op, func(b Branch, o Op) int { return compareOps(b.Op, o) })
	if found {
		return t.Ops[i].Stamp, nil
	}
	result, err := op.Apply(t.Msg)
	if err != nil {
		return nil, err
	}
	child := &Timestamp{Msg: result}
	t.Ops = slices.Insert(t.Ops, i, Branch{Op: Op{Tag: op.Tag, Arg: slices.Clone(op.Arg)}, Stamp: child})
	return child, nil
}

func (t *Timestamp) graft(op Op, child *Timestamp) error {
	i, found := slices.BinarySearchFunc(t.Ops, op, func(b Branch, o Op) int { return compareOps(b.Op, o) })
	if found {
		return t.Ops[i].Stamp.Merge(child)
	}
	t.Ops = slices.Insert(t.Ops, i, Branch{Op: op, Stamp: child})
	return nil
}

func (t *Timestamp) Merge(other *Timestamp) error {
	if !bytes.Equal(t.Msg, other.Msg) {
		return errors.New("cannot merge timestamps for different messages")
	}
	for _, a := range other.Attestations {
		t.Attest(a)
	}
	for _, b := range other.Ops {
		child, err := t.Do(b.Op)
		if err != nil {
			return err
		}
		if err := child.Merge(b.Stamp); err != nil {
			return err
		}
	}
	return nil
}

func (t *Timestamp) All() []Attested {
	var out []Attested
	t.walk(func(node *Timestamp) {
		for _, a := range node.Attestations {
			out = append(out, Attested{Msg: node.Msg, Attestation: a})
		}
	})
	return out
}

func (t *Timestamp) Find(msg []byte) *Timestamp {
	var found *Timestamp
	t.walk(func(node *Timestamp) {
		if found == nil && bytes.Equal(node.Msg, msg) {
			found = node
		}
	})
	return found
}

func (t *Timestamp) walk(fn func(*Timestamp)) {
	fn(t)
	for _, b := range t.Ops {
		b.Stamp.walk(fn)
	}
}

func (t *Timestamp) MarshalBinary() ([]byte, error) {
	var w writer
	if err := t.write(&w); err != nil {
		return nil, err
	}
	return w.buf, nil
}

func (t *Timestamp) write(w *writer) error {
	if len(t.Attestations) == 0 && len(t.Ops) == 0 {
		return errors.New("an empty timestamp cannot be serialized")
	}
	n := len(t.Attestations)
	for _, a := range t.Attestations[:max(n-1, 0)] {
		w.bytes([]byte{0xff, 0x00})
		w.attestation(a)
	}
	if len(t.Ops) == 0 {
		w.bytes([]byte{0x00})
		w.attestation(t.Attestations[n-1])
		return nil
	}
	if n > 0 {
		w.bytes([]byte{0xff, 0x00})
		w.attestation(t.Attestations[n-1])
	}
	for i, b := range t.Ops {
		if i < len(t.Ops)-1 {
			w.bytes([]byte{0xff})
		}
		w.op(b.Op)
		if err := b.Stamp.write(w); err != nil {
			return err
		}
	}
	return nil
}

func ParseTimestamp(raw, msg []byte) (*Timestamp, error) {
	if len(msg) > maxMsgLen {
		return nil, fmt.Errorf("message of %d bytes exceeds the %d byte limit", len(msg), maxMsgLen)
	}
	r := &reader{buf: raw}
	t, err := r.timestamp(slices.Clone(msg), maxDepth)
	if err != nil {
		return nil, err
	}
	if r.pos != len(r.buf) {
		return nil, ErrTrailingBytes
	}
	return t, nil
}

type File struct {
	HashOp    byte
	Timestamp *Timestamp
}

func NewFile(hashOp byte, digest []byte) (*File, error) {
	if n := DigestLen(hashOp); n == 0 || n != len(digest) {
		return nil, fmt.Errorf("digest of %d bytes does not fit hash operation 0x%02x", len(digest), hashOp)
	}
	t, err := New(digest)
	if err != nil {
		return nil, err
	}
	return &File{HashOp: hashOp, Timestamp: t}, nil
}

func (f *File) Digest() []byte { return f.Timestamp.Msg }

func ParseFile(raw []byte) (*File, error) {
	if !bytes.HasPrefix(raw, magic) {
		return nil, ErrBadMagic
	}
	r := &reader{buf: raw, pos: len(magic)}
	major, err := r.byte()
	if err != nil {
		return nil, err
	}
	if major != majorVersion {
		return nil, fmt.Errorf("unsupported proof version %d", major)
	}
	hashOp, err := r.byte()
	if err != nil {
		return nil, err
	}
	n := DigestLen(hashOp)
	if n == 0 {
		return nil, fmt.Errorf("unknown file hash operation 0x%02x", hashOp)
	}
	digest, err := r.bytes(n)
	if err != nil {
		return nil, err
	}
	t, err := r.timestamp(slices.Clone(digest), maxDepth)
	if err != nil {
		return nil, err
	}
	if r.pos != len(r.buf) {
		return nil, ErrTrailingBytes
	}
	return &File{HashOp: hashOp, Timestamp: t}, nil
}

func (f *File) MarshalBinary() ([]byte, error) {
	if DigestLen(f.HashOp) != len(f.Timestamp.Msg) {
		return nil, errors.New("file digest does not fit its hash operation")
	}
	w := writer{buf: slices.Clone(magic)}
	w.bytes([]byte{majorVersion, f.HashOp})
	w.bytes(f.Timestamp.Msg)
	if err := f.Timestamp.write(&w); err != nil {
		return nil, err
	}
	return w.buf, nil
}

type reader struct {
	buf []byte
	pos int
}

func (r *reader) byte() (byte, error) {
	b, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || len(r.buf)-r.pos < n {
		return nil, ErrTruncated
	}
	out := r.buf[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *reader) varUint() (uint64, error) {
	var v uint64
	for shift := uint(0); ; shift += 7 {
		b, err := r.byte()
		if err != nil {
			return 0, err
		}
		if shift >= 64 || (shift == 63 && b&0x7f > 1) {
			return 0, errors.New("varuint overflows 64 bits")
		}
		v |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, nil
		}
	}
}

func (r *reader) varBytes(maxLen, minLen int) ([]byte, error) {
	n, err := r.varUint()
	if err != nil {
		return nil, err
	}
	if n > uint64(maxLen) {
		return nil, fmt.Errorf("varbytes of %d bytes exceed the %d byte limit", n, maxLen)
	}
	if n < uint64(minLen) {
		return nil, fmt.Errorf("varbytes of %d bytes are under the %d byte minimum", n, minLen)
	}
	return r.bytes(int(n))
}

func (r *reader) timestamp(msg []byte, depth int) (*Timestamp, error) {
	if depth == 0 {
		return nil, errors.New("proof nests deeper than the recursion limit")
	}
	t := &Timestamp{Msg: msg}
	for {
		tag, err := r.byte()
		if err != nil {
			return nil, err
		}
		more := tag == 0xff
		if more {
			if tag, err = r.byte(); err != nil {
				return nil, err
			}
		}
		if err := r.element(t, tag, depth); err != nil {
			return nil, err
		}
		if !more {
			return t, nil
		}
	}
}

func (r *reader) element(t *Timestamp, tag byte, depth int) error {
	if tag == 0x00 {
		a, err := r.attestation()
		if err != nil {
			return err
		}
		t.Attest(a)
		return nil
	}
	if !knownOp(tag) {
		return fmt.Errorf("unknown operation 0x%02x", tag)
	}
	op := Op{Tag: tag}
	if hasArg(tag) {
		arg, err := r.varBytes(maxResultLen, 1)
		if err != nil {
			return err
		}
		op.Arg = slices.Clone(arg)
	}
	result, err := op.Apply(t.Msg)
	if err != nil {
		return err
	}
	child, err := r.timestamp(result, depth-1)
	if err != nil {
		return err
	}
	return t.graft(op, child)
}

func (r *reader) attestation() (Attestation, error) {
	tag, err := r.bytes(8)
	if err != nil {
		return Attestation{}, err
	}
	payload, err := r.varBytes(maxPayloadLen, 0)
	if err != nil {
		return Attestation{}, err
	}
	a := Attestation{Tag: [8]byte(tag)}
	p := &reader{buf: payload}
	switch {
	case a.Tag == TagPending:
		uri, err := p.varBytes(maxURILen, 0)
		if err != nil {
			return Attestation{}, fmt.Errorf("pending attestation: %w", err)
		}
		for _, c := range uri {
			if strings.IndexByte(uriChars, c) < 0 {
				return Attestation{}, fmt.Errorf("pending attestation URI has the invalid character %q", c)
			}
		}
		a.URI = string(uri)
	case hasHeight(a.Tag):
		if a.Height, err = p.varUint(); err != nil {
			return Attestation{}, fmt.Errorf("attestation height: %w", err)
		}
	default:
		a.Payload = slices.Clone(payload)
		return a, nil
	}
	if p.pos != len(p.buf) {
		return Attestation{}, fmt.Errorf("attestation payload: %w", ErrTrailingBytes)
	}
	return a, nil
}

type writer struct {
	buf []byte
}

func (w *writer) bytes(b []byte) { w.buf = append(w.buf, b...) }

func (w *writer) varUint(v uint64) {
	for v > 0x7f {
		w.buf = append(w.buf, byte(v&0x7f)|0x80)
		v >>= 7
	}
	w.buf = append(w.buf, byte(v))
}

func (w *writer) varBytes(b []byte) {
	w.varUint(uint64(len(b)))
	w.bytes(b)
}

func (w *writer) op(o Op) {
	w.buf = append(w.buf, o.Tag)
	if hasArg(o.Tag) {
		w.varBytes(o.Arg)
	}
}

func (w *writer) attestation(a Attestation) {
	w.bytes(a.Tag[:])
	w.varBytes(a.payload())
}
