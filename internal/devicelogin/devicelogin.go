package devicelogin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxReply        = 64 << 10
	slowDownStep    = 5 * time.Second
	defaultInterval = 5 * time.Second
)

var (
	ErrDenied  = errors.New("the sign-in was denied in the browser")
	ErrExpired = errors.New("the sign-in code expired or was already used: run euthyne login again")
	errPending = errors.New("authorization pending")
	errSlow    = errors.New("slow down")
)

type Client struct {
	BaseURL string
	HTTP    *http.Client
}

type CodeRequest struct {
	ClientName    string `json:"client_name"`
	OS            string `json:"os"`
	ClientVersion string `json:"client_version,omitempty"`
	PublicKey     string `json:"public_key"`
}

type Code struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type Grant struct {
	EnrolmentToken string    `json:"enrolment_token"`
	ExpiresAt      time.Time `json:"expires_at"`
	Org            string    `json:"org"`
	Human          string    `json:"human"`
	User           string    `json:"user"`
	Device         string    `json:"device"`
}

type problem struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Error  string `json:"error"`
}

func (c Client) Start(ctx context.Context, req CodeRequest) (Code, error) {
	status, raw, err := c.post(ctx, "/v1/device/code", req)
	if err != nil {
		return Code{}, err
	}
	if status != http.StatusOK {
		return Code{}, failure("start the sign-in", status, raw)
	}
	var code Code
	if err := json.Unmarshal(raw, &code); err != nil {
		return Code{}, fmt.Errorf("decode the sign-in code: %w", err)
	}
	if code.DeviceCode == "" || code.UserCode == "" || code.ExpiresIn <= 0 {
		return Code{}, errors.New("the server sent an incomplete sign-in code")
	}
	if _, err := SafeURL(code.VerificationURI); err != nil {
		return Code{}, err
	}
	return code, nil
}

func (c Client) Poll(ctx context.Context, deviceCode string) (Grant, error) {
	status, raw, err := c.post(ctx, "/v1/device/token", map[string]string{"device_code": deviceCode})
	if err != nil {
		return Grant{}, err
	}
	if status == http.StatusOK {
		var g Grant
		if err := json.Unmarshal(raw, &g); err != nil {
			return Grant{}, fmt.Errorf("decode the sign-in grant: %w", err)
		}
		if g.EnrolmentToken == "" || g.Org == "" {
			return Grant{}, errors.New("the server sent an incomplete sign-in grant")
		}
		return g, nil
	}
	var p problem
	_ = json.Unmarshal(raw, &p)
	switch p.Code {
	case "authorization_pending":
		return Grant{}, errPending
	case "slow_down":
		return Grant{}, errSlow
	case "access_denied":
		return Grant{}, ErrDenied
	case "expired_token", "invalid_grant":
		return Grant{}, ErrExpired
	}
	return Grant{}, failure("poll the sign-in", status, raw)
}

func (c Client) Wait(ctx context.Context, code Code, now func() time.Time, sleep func(context.Context, time.Duration) error) (Grant, error) {
	interval := time.Duration(code.Interval) * time.Second
	if interval <= 0 {
		interval = defaultInterval
	}
	deadline := now().Add(time.Duration(code.ExpiresIn) * time.Second)
	for {
		if err := sleep(ctx, interval); err != nil {
			return Grant{}, err
		}
		g, err := c.Poll(ctx, code.DeviceCode)
		switch {
		case err == nil:
			return g, nil
		case errors.Is(err, errSlow):
			interval += slowDownStep
		case !errors.Is(err, errPending):
			return Grant{}, err
		}
		if now().After(deadline) {
			return Grant{}, ErrExpired
		}
	}
}

func Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func SafeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("the server sent a verification URL that is not a plain web address")
	}
	switch u.Scheme {
	case "https":
		return u, nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return u, nil
		}
	}
	return nil, errors.New("the server sent a verification URL that is not https")
}

func (c Client) post(ctx context.Context, path string, body any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, fmt.Errorf("encode %s: %w", path, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.BaseURL, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, fmt.Errorf("build %s: %w", path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return 0, nil, fmt.Errorf("read %s reply: %w", path, err)
	}
	return resp.StatusCode, reply, nil
}

func failure(what string, status int, raw []byte) error {
	var p problem
	if json.Unmarshal(raw, &p) == nil && p.Detail+p.Error != "" {
		return fmt.Errorf("%s: server answered %d: %s", what, status, p.Detail+p.Error)
	}
	return fmt.Errorf("%s: server answered %d", what, status)
}
