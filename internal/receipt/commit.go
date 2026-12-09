package receipt

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

const (
	commitmentDomain = "euthyne/v1"
	sessionKeyDomain = "euthyne/v1/session"
	keyIDDomain      = "euthyne/v1/key-id"
	CommitmentEpoch  = 1
)

func SessionCommitmentKey(commitmentKey []byte, sessionID string) []byte {
	mac := hmac.New(sha256.New, commitmentKey)
	mac.Write([]byte(sessionKeyDomain))
	mac.Write([]byte{0})
	mac.Write([]byte(sessionID))
	return mac.Sum(nil)
}

func Salt(key []byte, receiptID, field string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(commitmentDomain))
	mac.Write([]byte{0})
	mac.Write([]byte(receiptID))
	mac.Write([]byte{0})
	mac.Write([]byte(field))
	return mac.Sum(nil)
}

func Commitment(salt, value []byte) string {
	h := sha256.New()
	h.Write(salt)
	h.Write(value)
	return hex.EncodeToString(h.Sum(nil))
}

func Commit(key []byte, receiptID, field string, value []byte) Subject {
	return Subject{
		Name:   field,
		Digest: map[string]string{"sha256": Commitment(Salt(key, receiptID, field), value)},
	}
}

func CommitmentKeyID(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(keyIDDomain))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}
