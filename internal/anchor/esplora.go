package anchor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
)

const maxEsploraReply = 1024

var DefaultEsplora = []string{"https://blockstream.info/api", "https://mempool.space/api"}

var blockHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type Esplora struct {
	URLs []string
	HTTP *http.Client
}

func ParseSources(list string) ([]string, error) {
	var out []string
	for _, raw := range strings.Split(list, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
			return nil, fmt.Errorf("source %q is not an http(s) URL", raw)
		}
		out = append(out, strings.TrimSuffix(raw, "/"))
	}
	return out, nil
}

func (e Esplora) Header(ctx context.Context, height uint64) (ots.Header, error) {
	if len(e.URLs) == 0 {
		return ots.Header{}, errors.New("no block header source configured")
	}
	var agreed *ots.Header
	for _, base := range e.URLs {
		h, err := e.fetch(ctx, base, height)
		if err != nil {
			return ots.Header{}, err
		}
		if agreed != nil && *agreed != h {
			return ots.Header{}, fmt.Errorf("block header sources disagree on block %d", height)
		}
		agreed = &h
	}
	return *agreed, nil
}

func (e Esplora) fetch(ctx context.Context, base string, height uint64) (ots.Header, error) {
	host := base
	if u, err := url.Parse(base); err == nil {
		host = u.Host
	}
	hash, err := e.get(ctx, base+"/block-height/"+strconv.FormatUint(height, 10))
	if err != nil {
		return ots.Header{}, fmt.Errorf("%s: block %d: %w", host, height, err)
	}
	if !blockHashPattern.MatchString(hash) {
		return ots.Header{}, fmt.Errorf("%s: block %d: not a block hash", host, height)
	}
	raw, err := e.get(ctx, base+"/block/"+hash+"/header")
	if err != nil {
		return ots.Header{}, fmt.Errorf("%s: header of block %d: %w", host, height, err)
	}
	h, err := ots.ParseHeaderHex(raw)
	if err != nil {
		return ots.Header{}, fmt.Errorf("%s: header of block %d: %w", host, height, err)
	}
	if h.Hash() != hash {
		return ots.Header{}, fmt.Errorf("%s: header of block %d does not hash to %s", host, height, hash)
	}
	return h, nil
}

func (e Esplora) get(ctx context.Context, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := noRedirects(e.HTTP).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxEsploraReply))
	if err != nil {
		return "", fmt.Errorf("read reply: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("answered %d", resp.StatusCode)
	}
	return strings.TrimSpace(string(raw)), nil
}
