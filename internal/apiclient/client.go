package apiclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

var (
	ErrDeviceRejected       = errors.New("the server no longer accepts this device's token")
	ErrAuthorizationPending = errors.New("waiting for approval in the browser")
	ErrSlowDown             = errors.New("polling too fast")
	ErrAccessDenied         = errors.New("sign-in denied in the browser")
	ErrExpiredToken         = errors.New("device code expired or already used")
)

type Client struct {
	BaseURL     string
	HTTP        *http.Client
	DeviceToken string
}

func (c Client) Upload(ctx context.Context, envelopes []dsse.Envelope) ([]BatchResult, error) {
	_, results, err := c.UploadBatch(ctx, nil, envelopes)
	return results, err
}

func (c Client) UploadBatch(ctx context.Context, mandates []MandateUpload, envelopes []dsse.Envelope) ([]BatchResult, []BatchResult, error) {
	if envelopes == nil {
		envelopes = []dsse.Envelope{}
	}
	body, err := json.Marshal(BatchRequest{Mandates: mandates, Envelopes: envelopes})
	if err != nil {
		return nil, nil, fmt.Errorf("encode batch: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/receipts:batch", body)
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, nil, serverError("upload receipts", status, raw)
	}
	var resp BatchResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, nil, fmt.Errorf("decode upload response: %w", err)
	}
	if len(resp.Results) != len(envelopes) || len(resp.Mandates) != len(mandates) {
		return nil, nil, fmt.Errorf("server answered %d results for %d receipts and %d for %d mandates", len(resp.Results), len(envelopes), len(resp.Mandates), len(mandates))
	}
	return resp.Mandates, resp.Results, nil
}

func (c Client) Enrol(ctx context.Context, token string, device ed25519.PrivateKey) (EnrolResponse, error) {
	return c.EnrolWithConsent(ctx, token, device, nil)
}

func (c Client) EnrolWithConsent(ctx context.Context, token string, device ed25519.PrivateKey, consent *Consent) (EnrolResponse, error) {
	pub := base64.StdEncoding.EncodeToString(device.Public().(ed25519.PublicKey))
	sig := ed25519.Sign(device, EnrolmentMessage(TokenHash(token), pub))
	body, err := json.Marshal(EnrolRequest{Token: token, PublicKey: pub, Signature: base64.StdEncoding.EncodeToString(sig), Consent: consent})
	if err != nil {
		return EnrolResponse{}, fmt.Errorf("encode enrolment: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/devices", body)
	if err != nil {
		return EnrolResponse{}, err
	}
	if status != http.StatusCreated {
		return EnrolResponse{}, serverError("enrol device", status, raw)
	}
	var resp EnrolResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return EnrolResponse{}, fmt.Errorf("decode enrolment response: %w", err)
	}
	return resp, nil
}

func (c Client) RecordConsent(ctx context.Context, consent Consent) (ConsentRecord, error) {
	body, err := json.Marshal(consent)
	if err != nil {
		return ConsentRecord{}, fmt.Errorf("encode consent: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/device/consent", body)
	if err != nil {
		return ConsentRecord{}, err
	}
	if status != http.StatusCreated {
		return ConsentRecord{}, serverError("record consent", status, raw)
	}
	var resp ConsentRecord
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ConsentRecord{}, fmt.Errorf("decode consent record: %w", err)
	}
	return resp, nil
}

func (c Client) WithdrawConsent(ctx context.Context) (ConsentWithdrawal, error) {
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/device/consent:withdraw", nil)
	if err != nil {
		return ConsentWithdrawal{}, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return ConsentWithdrawal{}, fmt.Errorf("%w: %w", ErrDeviceRejected, serverError("withdraw consent", status, raw))
	default:
		return ConsentWithdrawal{}, serverError("withdraw consent", status, raw)
	}
	var resp ConsentWithdrawal
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ConsentWithdrawal{}, fmt.Errorf("decode consent withdrawal: %w", err)
	}
	return resp, nil
}

func (c Client) StartDeviceLogin(ctx context.Context, req DeviceCodeRequest) (DeviceCodeResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return DeviceCodeResponse{}, fmt.Errorf("encode device code request: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/device/code", body)
	if err != nil {
		return DeviceCodeResponse{}, err
	}
	if status != http.StatusOK {
		return DeviceCodeResponse{}, serverError("start device login", status, raw)
	}
	var resp DeviceCodeResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return DeviceCodeResponse{}, fmt.Errorf("decode device code: %w", err)
	}
	return resp, nil
}

func (c Client) PollDeviceLogin(ctx context.Context, deviceCode string) (DeviceTokenResponse, error) {
	body, err := json.Marshal(DeviceTokenRequest{DeviceCode: deviceCode})
	if err != nil {
		return DeviceTokenResponse{}, fmt.Errorf("encode device token request: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/device/token", body)
	if err != nil {
		return DeviceTokenResponse{}, err
	}
	if status == http.StatusOK {
		var resp DeviceTokenResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return DeviceTokenResponse{}, fmt.Errorf("decode device token: %w", err)
		}
		return resp, nil
	}
	var p Problem
	_ = json.Unmarshal(raw, &p)
	switch p.Code {
	case CodeAuthorizationPending:
		return DeviceTokenResponse{}, ErrAuthorizationPending
	case CodeSlowDown:
		return DeviceTokenResponse{}, ErrSlowDown
	case CodeAccessDenied:
		return DeviceTokenResponse{}, ErrAccessDenied
	case CodeExpiredToken, CodeInvalidGrant:
		return DeviceTokenResponse{}, ErrExpiredToken
	}
	return DeviceTokenResponse{}, serverError("poll device login", status, raw)
}

func (c Client) Proof(ctx context.Context, index uint64) (receipt.LogProof, bool, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/v1/log/proof/"+strconv.FormatUint(index, 10), nil)
	if err != nil {
		return receipt.LogProof{}, false, err
	}
	switch status {
	case http.StatusAccepted:
		return receipt.LogProof{}, false, nil
	case http.StatusOK:
		var p receipt.LogProof
		if err := json.Unmarshal(raw, &p); err != nil {
			return receipt.LogProof{}, false, fmt.Errorf("decode proof: %w", err)
		}
		if p.Index != index {
			return receipt.LogProof{}, false, fmt.Errorf("server answered a proof for index %d, want %d", p.Index, index)
		}
		if p.Inclusion == nil {
			p.Inclusion = [][]byte{}
		}
		return p, true, nil
	}
	return receipt.LogProof{}, false, serverError("fetch inclusion proof", status, raw)
}

func (c Client) Checkpoint(ctx context.Context) ([]byte, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/checkpoint", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, serverError("fetch checkpoint", status, raw)
	}
	return raw, nil
}

func (c Client) Consistency(ctx context.Context, from, to uint64) ([][]byte, error) {
	path := "/v1/log/consistency/" + strconv.FormatUint(from, 10) + "/" + strconv.FormatUint(to, 10)
	status, raw, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, serverError("fetch consistency proof", status, raw)
	}
	var resp Consistency
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode consistency proof: %w", err)
	}
	if resp.From != from || resp.To != to {
		return nil, fmt.Errorf("server answered a consistency proof from %d to %d, want %d to %d", resp.From, resp.To, from, to)
	}
	return resp.Proof, nil
}

func (c Client) LogKey(ctx context.Context) (string, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/v1/log/key", nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", serverError("fetch log key", status, raw)
	}
	return strings.TrimSpace(string(raw)), nil
}

func (c Client) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.BaseURL, "/")+path, reader)
	if err != nil {
		return 0, nil, fmt.Errorf("build request %s %s: %w", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.DeviceToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.DeviceToken)
	}
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("read %s %s response: %w", method, path, err)
	}
	return resp.StatusCode, raw, nil
}

func serverError(what string, status int, raw []byte) error {
	var body struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(raw, &body); err == nil && body.Error+body.Detail != "" {
		return fmt.Errorf("%s: server answered %d: %s", what, status, body.Error+body.Detail)
	}
	return fmt.Errorf("%s: server answered %d", what, status)
}

func StatusListURL(server, org string) string {
	return strings.TrimSuffix(server, "/") + "/v1/orgs/" + org + PolicyStatusRoute
}

func (c Client) Policy(ctx context.Context) (PolicyBundle, bool, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/v1/policy", nil)
	if err != nil {
		return PolicyBundle{}, false, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return PolicyBundle{}, false, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return PolicyBundle{}, false, fmt.Errorf("%w: %w", ErrDeviceRejected, serverError("fetch org policy", status, raw))
	default:
		return PolicyBundle{}, false, serverError("fetch org policy", status, raw)
	}
	var b PolicyBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return PolicyBundle{}, false, fmt.Errorf("decode org policy: %w", err)
	}
	return b, true, nil
}

func (c Client) PublishPolicy(ctx context.Context, b PolicyBundle) (PolicyPublished, error) {
	body, err := json.Marshal(b)
	if err != nil {
		return PolicyPublished{}, fmt.Errorf("encode org policy: %w", err)
	}
	status, raw, err := c.do(ctx, http.MethodPost, "/v1/policy", body)
	if err != nil {
		return PolicyPublished{}, err
	}
	if status != http.StatusOK {
		return PolicyPublished{}, serverError("publish org policy", status, raw)
	}
	var resp PolicyPublished
	if err := json.Unmarshal(raw, &resp); err != nil {
		return PolicyPublished{}, fmt.Errorf("decode publish response: %w", err)
	}
	return resp, nil
}

func (c Client) PolicyVersion(ctx context.Context, id, digest string) ([]byte, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/v1/policy/versions/"+url.PathEscape(digest)+"?id="+url.QueryEscape(id), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, serverError("fetch org policy version", status, raw)
	}
	var b PolicyBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("decode org policy version: %w", err)
	}
	return b.Credential, nil
}
