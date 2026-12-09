package ots

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

const HeaderLen = 80

type Header [HeaderLen]byte

func ParseHeader(raw []byte) (Header, error) {
	if len(raw) != HeaderLen {
		return Header{}, fmt.Errorf("block header is %d bytes, want %d", len(raw), HeaderLen)
	}
	return Header(raw), nil
}

func ParseHeaderHex(s string) (Header, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return Header{}, fmt.Errorf("decode block header hex: %w", err)
	}
	return ParseHeader(raw)
}

func (h Header) MerkleRoot() []byte { return slices.Clone(h[36:68]) }

func (h Header) Time() time.Time {
	return time.Unix(int64(binary.LittleEndian.Uint32(h[68:72])), 0).UTC()
}

func (h Header) Hash() string {
	first := sha256.Sum256(h[:])
	second := sha256.Sum256(first[:])
	slices.Reverse(second[:])
	return hex.EncodeToString(second[:])
}

func (a Attestation) VerifyHeader(msg []byte, h Header) error {
	if a.Tag != TagBitcoin {
		return fmt.Errorf("%s is not checked against a block header", a)
	}
	if len(msg) != sha256.Size {
		return fmt.Errorf("attested message is %d bytes, want %d", len(msg), sha256.Size)
	}
	if !bytes.Equal(msg, h[36:68]) {
		return fmt.Errorf("proof does not match the merkle root of block %d", a.Height)
	}
	return nil
}
