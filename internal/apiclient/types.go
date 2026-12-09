package apiclient

import (
	"encoding/json"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const (
	MaxBatch          = 500
	MaxEnvelope       = 64 << 10
	maxReplyBytes     = 16 << 20
	StatusPending     = "pending"
	StatusAccepted    = "accepted"
	StatusDuplicate   = "duplicate"
	StatusRejected    = "rejected"
	PolicyStatusRoute = "/policy-status"
)

type BatchRequest struct {
	Mandates  []MandateUpload `json:"mandates,omitempty"`
	Envelopes []dsse.Envelope `json:"envelopes"`
}

type MandateUpload struct {
	Credential json.RawMessage `json:"credential"`
	Cert       dsse.Envelope   `json:"cert"`
}

type EnrolRequest struct {
	Token     string   `json:"token"`
	PublicKey string   `json:"public_key"`
	Signature string   `json:"signature"`
	Consent   *Consent `json:"consent,omitempty"`
}

type Consent struct {
	TextVersion string `json:"text_version"`
	Surface     string `json:"surface"`
	AcceptedAt  string `json:"accepted_at"`
}

type ConsentRecord struct {
	ID          string    `json:"id"`
	Org         string    `json:"org"`
	Device      string    `json:"device"`
	TextVersion string    `json:"text_version"`
	Surface     string    `json:"surface"`
	AcceptedAt  time.Time `json:"accepted_at"`
	RecordedAt  time.Time `json:"recorded_at"`
}

type ConsentWithdrawal struct {
	Device      string    `json:"device"`
	Org         string    `json:"org"`
	Withdrawn   int       `json:"withdrawn"`
	WithdrawnAt time.Time `json:"withdrawn_at"`
}

type EnrolResponse struct {
	Device      string `json:"device"`
	Org         string `json:"org"`
	Human       string `json:"human,omitempty"`
	DeviceToken string `json:"device_token"`
}

type BatchResult struct {
	Status    string  `json:"status"`
	Code      string  `json:"code,omitempty"`
	Digest    string  `json:"digest,omitempty"`
	ID        string  `json:"id,omitempty"`
	LogIndex  *uint64 `json:"log_index,omitempty"`
	ClockSkew bool    `json:"clock_skew,omitempty"`
	Error     string  `json:"error,omitempty"`
}

type BatchResponse struct {
	Mandates []BatchResult `json:"mandates,omitempty"`
	Results  []BatchResult `json:"results"`
}

type Pending struct {
	Status   string `json:"status"`
	LogIndex uint64 `json:"log_index"`
}

type Consistency struct {
	From  uint64   `json:"from"`
	To    uint64   `json:"to"`
	Proof [][]byte `json:"proof"`
}

type Health struct {
	Status  string `json:"status"`
	LogSize uint64 `json:"log_size"`
}

type DeviceCodeRequest struct {
	ClientName    string `json:"client_name"`
	OS            string `json:"os"`
	ClientVersion string `json:"client_version,omitempty"`
	PublicKey     string `json:"public_key"`
}

type DeviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type DeviceTokenRequest struct {
	DeviceCode string `json:"device_code"`
}

type DeviceTokenResponse struct {
	EnrolmentToken string    `json:"enrolment_token"`
	ExpiresAt      time.Time `json:"expires_at"`
	Org            string    `json:"org"`
	Human          string    `json:"human"`
	User           string    `json:"user"`
	Device         string    `json:"device"`
}

type PolicyBundle struct {
	Credential json.RawMessage `json:"credential,omitempty"`
	StatusList json.RawMessage `json:"status_list"`
}

type PolicyPublished struct {
	Policy   string `json:"policy"`
	Version  int    `json:"version"`
	Digest   string `json:"digest"`
	LogIndex uint64 `json:"log_index"`
}
