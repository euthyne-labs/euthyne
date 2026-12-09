package receipt

import (
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	idPrefix  = "rcpt_"
	crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	ulidLen   = 26
)

func NewID(now time.Time, random io.Reader) (string, error) {
	return NewULID(idPrefix, now, random)
}

func NewULID(prefix string, now time.Time, random io.Reader) (string, error) {
	var b [16]byte
	ms := uint64(now.UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	if _, err := io.ReadFull(random, b[6:]); err != nil {
		return "", fmt.Errorf("read randomness for %sid: %w", prefix, err)
	}
	return prefix + encodeULID(b), nil
}

func EncodeULIDBytes(b [16]byte) string {
	return encodeULID(b)
}

func encodeULID(b [16]byte) string {
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	out := make([]byte, ulidLen)
	for i := ulidLen - 1; i >= 0; i-- {
		out[i] = crockford[lo&31]
		lo = lo>>5 | hi<<59
		hi >>= 5
	}
	return string(out)
}

func ValidateID(id string) error {
	body, ok := strings.CutPrefix(id, idPrefix)
	if !ok {
		return fmt.Errorf("receipt id %q lacks the %s prefix", id, idPrefix)
	}
	if len(body) != ulidLen {
		return fmt.Errorf("receipt id %q has %d characters after the prefix, want %d", id, len(body), ulidLen)
	}
	for _, r := range body {
		if !strings.ContainsRune(crockford, r) {
			return fmt.Errorf("receipt id %q contains %q", id, r)
		}
	}
	return nil
}
