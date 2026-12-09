package mandate

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	maxBase58Chars = 128
	maxDIDKeyChars = 2*maxBase58Chars + 16
)

var (
	ed25519PubCodec = []byte{0xed, 0x01}
	base58Index     = func() [256]int {
		var idx [256]int
		for i := range idx {
			idx[i] = -1
		}
		for i, c := range base58Alphabet {
			idx[c] = i
		}
		return idx
	}()
)

func encodeBase58(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	n := new(big.Int).SetBytes(b)
	radix, mod := big.NewInt(58), new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, radix, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for range zeros {
		out = append(out, '1')
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func decodeBase58(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base58 string")
	}
	if len(s) > maxBase58Chars {
		return nil, fmt.Errorf("base58 string of %d characters is longer than %d", len(s), maxBase58Chars)
	}
	n, radix := new(big.Int), big.NewInt(58)
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	for i := 0; i < len(s); i++ {
		v := base58Index[s[i]]
		if v < 0 {
			return nil, fmt.Errorf("base58 string has an invalid character at %d", i)
		}
		n.Mul(n, radix)
		n.Add(n, big.NewInt(int64(v)))
	}
	return append(make([]byte, zeros), n.Bytes()...), nil
}

func multibase(b []byte) string {
	return "z" + encodeBase58(b)
}

func decodeMultibase(s string) ([]byte, error) {
	body, ok := strings.CutPrefix(s, "z")
	if !ok {
		return nil, errors.New("multibase value is not base58-btc")
	}
	return decodeBase58(body)
}

func PublicKeyMultibase(pub ed25519.PublicKey) string {
	return multibase(append(append([]byte{}, ed25519PubCodec...), pub...))
}

func DIDKey(pub ed25519.PublicKey) string {
	return "did:key:" + PublicKeyMultibase(pub)
}

func VerificationMethod(pub ed25519.PublicKey) string {
	mb := PublicKeyMultibase(pub)
	return "did:key:" + mb + "#" + mb
}

func ParseDIDKey(did string) (ed25519.PublicKey, error) {
	if len(did) > maxDIDKeyChars {
		return nil, fmt.Errorf("did:key of %d characters is too long", len(did))
	}
	id, fragment, hasFragment := strings.Cut(did, "#")
	mb, ok := strings.CutPrefix(id, "did:key:")
	if !ok {
		return nil, fmt.Errorf("%q is not a did:key", did)
	}
	if hasFragment && fragment != mb {
		return nil, fmt.Errorf("did:key fragment %q does not name the key itself", fragment)
	}
	raw, err := decodeMultibase(mb)
	if err != nil {
		return nil, fmt.Errorf("did:key: %w", err)
	}
	if len(raw) != len(ed25519PubCodec)+ed25519.PublicKeySize || raw[0] != ed25519PubCodec[0] || raw[1] != ed25519PubCodec[1] {
		return nil, errors.New("did:key is not an Ed25519 public key")
	}
	if multibase(raw) != mb {
		return nil, errors.New("did:key is not in canonical base58 form")
	}
	return ed25519.PublicKey(raw[2:]), nil
}
