package otel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	SourceLogs    = "otel_logs"
	SourceMetrics = "otel_metrics"
	maxSeen       = 2048
	maxModels     = 16
)

var (
	sessionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	modelPattern   = regexp.MustCompile(`^[A-Za-z0-9_.:/@\[\]+-]{1,128}$`)
)

type Store struct {
	Dir string
}

type SessionUsage struct {
	Session string             `json:"session"`
	Logs    receipt.Counters   `json:"logs"`
	Delta   receipt.Counters   `json:"metrics_delta"`
	Series  map[string]float64 `json:"metrics_cumulative,omitempty"`
	Models  []string           `json:"models,omitempty"`
	Seen    []string           `json:"seen,omitempty"`
}

func (s Store) path(session string) (string, error) {
	if !sessionPattern.MatchString(session) {
		return "", errors.New("session id is not a safe usage file name")
	}
	return filepath.Join(s.Dir, session+".json"), nil
}

func (s Store) Load(session string) (SessionUsage, error) {
	path, err := s.path(session)
	if err != nil {
		return SessionUsage{}, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return SessionUsage{Session: session}, nil
	}
	if err != nil {
		return SessionUsage{}, fmt.Errorf("read usage of %s: %w", session, err)
	}
	var u SessionUsage
	if err := json.Unmarshal(raw, &u); err != nil {
		return SessionUsage{}, fmt.Errorf("decode usage of %s: %w", session, err)
	}
	return u, nil
}

func (s Store) Save(u SessionUsage) error {
	path, err := s.path(u.Session)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(u)
	if err != nil {
		return fmt.Errorf("encode usage: %w", err)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create usage dir: %w", err)
	}
	return fsutil.WriteFileAtomic(path, raw, 0o600)
}

func (s Store) Effective(session string) (receipt.Counters, []string, string, error) {
	u, err := s.Load(session)
	if err != nil {
		return receipt.Counters{}, nil, "", err
	}
	total, source := u.Effective()
	return total, u.Models, source, nil
}

func (u SessionUsage) Effective() (receipt.Counters, string) {
	if !u.Logs.IsZero() {
		return u.Logs, SourceLogs
	}
	m := u.Delta
	for key, v := range u.Series {
		addMetric(&m, strings.Split(key, "|")[1], v)
	}
	if m.IsZero() {
		return receipt.Counters{}, ""
	}
	return m, SourceMetrics
}

func (u *SessionUsage) addRequest(r APIRequest) bool {
	if r.RequestID != "" {
		if slices.Contains(u.Seen, r.RequestID) {
			return false
		}
		u.Seen = append(u.Seen, r.RequestID)
		if len(u.Seen) > maxSeen {
			u.Seen = u.Seen[len(u.Seen)-maxSeen:]
		}
	}
	u.Logs = u.Logs.Add(receipt.Counters{
		TokensIn:         r.Input,
		TokensOut:        r.Output,
		TokensCacheRead:  r.CacheRead,
		TokensCacheWrite: r.CacheWrite,
		CostMicros:       r.CostMicros,
		Requests:         1,
		APIDurationMS:    r.DurationMS,
	})
	u.addModel(r.Model)
	return true
}

func (u *SessionUsage) addPoint(p MetricPoint) {
	if p.Cumulative {
		if u.Series == nil {
			u.Series = map[string]float64{}
		}
		u.Series[p.Series] = p.Value
	} else {
		addMetric(&u.Delta, p.Kind, p.Value)
	}
	u.addModel(p.Model)
}

func (u *SessionUsage) addModel(model string) {
	if model != "" && modelPattern.MatchString(model) && !slices.Contains(u.Models, model) && len(u.Models) < maxModels {
		u.Models = append(u.Models, model)
	}
}

func addMetric(c *receipt.Counters, kind string, v float64) {
	n := int64(math.Round(v))
	switch kind {
	case "input":
		c.TokensIn += n
	case "output":
		c.TokensOut += n
	case "cacheRead":
		c.TokensCacheRead += n
	case "cacheCreation":
		c.TokensCacheWrite += n
	case "cost":
		c.CostMicros += int64(math.Round(v * 1e6))
	}
}
