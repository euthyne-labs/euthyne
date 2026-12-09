package apiclient

import (
	"crypto/sha256"
	"encoding/hex"
)

const enrolmentDomain = "euthyne/v1/device-enrolment"

const (
	CodeAuthorizationPending = "authorization_pending"
	CodeSlowDown             = "slow_down"
	CodeExpiredToken         = "expired_token"
	CodeAccessDenied         = "access_denied"
	CodeInvalidGrant         = "invalid_grant"
)

type Problem struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail,omitempty"`
	Code      string `json:"code"`
	RequestID string `json:"request_id,omitempty"`
}

func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func EnrolmentMessage(tokenHash, publicKey string) []byte {
	return []byte(enrolmentDomain + "\x00" + tokenHash + "\x00" + publicKey)
}
