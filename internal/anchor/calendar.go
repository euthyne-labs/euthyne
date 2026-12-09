package anchor

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
)

const (
	acceptOTS        = "application/vnd.opentimestamps.v1"
	userAgent        = "euthyned"
	maxCalendarReply = 10_000
)

var DefaultCalendars = []string{
	"https://a.pool.opentimestamps.org",
	"https://b.pool.opentimestamps.org",
	"https://a.pool.eternitywall.com",
	"https://ots.btc.catallaxy.com",
}

var DefaultUpgradeFrom = []string{
	"https://*.calendar.opentimestamps.org",
	"https://*.calendar.eternitywall.com",
	"https://*.calendar.catallaxy.com",
}

var ErrPending = errors.New("calendar has not confirmed this commitment yet")

type Calendar struct {
	URL  string
	HTTP *http.Client
}

func (c Calendar) Submit(ctx context.Context, digest []byte) (*ots.Timestamp, error) {
	raw, status, err := c.do(ctx, http.MethodPost, "/digest", digest)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("calendar %s answered %d to a submission", c.URL, status)
	}
	t, err := ots.ParseTimestamp(raw, digest)
	if err != nil {
		return nil, fmt.Errorf("calendar %s answered an invalid timestamp: %w", c.URL, err)
	}
	return t, nil
}

func (c Calendar) Timestamp(ctx context.Context, commitment []byte) (*ots.Timestamp, error) {
	raw, status, err := c.do(ctx, http.MethodGet, "/timestamp/"+hex.EncodeToString(commitment), nil)
	if err != nil {
		return nil, err
	}
	switch status {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrPending
	default:
		return nil, fmt.Errorf("calendar %s answered %d to an upgrade", c.URL, status)
	}
	t, err := ots.ParseTimestamp(raw, commitment)
	if err != nil {
		return nil, fmt.Errorf("calendar %s answered an invalid timestamp: %w", c.URL, err)
	}
	return t, nil
}

func (c Calendar) do(ctx context.Context, method, route string, body []byte) ([]byte, int, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.URL, "/")+route, reader)
	if err != nil {
		return nil, 0, fmt.Errorf("build calendar request: %w", err)
	}
	req.Header.Set("Accept", acceptOTS)
	req.Header.Set("User-Agent", userAgent)
	resp, err := noRedirects(c.HTTP).Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("calendar %s: %w", c.URL, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCalendarReply+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read calendar %s reply: %w", c.URL, err)
	}
	if len(raw) > maxCalendarReply {
		return nil, 0, fmt.Errorf("calendar %s reply exceeds %d bytes", c.URL, maxCalendarReply)
	}
	return raw, resp.StatusCode, nil
}

func noRedirects(c *http.Client) *http.Client {
	if c == nil {
		c = http.DefaultClient
	}
	cp := *c
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}

type Allowlist []string

func (a Allowlist) Allows(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	for _, pattern := range a {
		p, err := url.Parse(pattern)
		if err != nil || p.Scheme != u.Scheme || p.Path != u.Path {
			continue
		}
		if ok, err := path.Match(p.Host, u.Host); err == nil && ok {
			return true
		}
	}
	return false
}
