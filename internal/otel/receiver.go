package otel

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultPort  = 47318
	maxBodyBytes = 4 << 20
)

type Receiver struct {
	Store   Store
	Secret  func() (string, error)
	Known   func(session string) bool
	OnUsage func(session string)
	Logger  *slog.Logger
	Now     func() time.Time

	mu   sync.Mutex
	last atomic.Int64
}

func (r *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/logs", r.export(r.ingestLogs))
	mux.HandleFunc("POST /v1/metrics", r.export(r.ingestMetrics))
	mux.HandleFunc("POST /v1/traces", r.export(func([]byte) ([]string, error) { return nil, nil }))
	mux.HandleFunc("POST "+WhoamiPath, r.whoami)
	return mux
}

func (r *Receiver) secret() string {
	if r.Secret == nil {
		return ""
	}
	s, err := r.Secret()
	if err != nil {
		r.log("receiver secret unavailable, refusing exports", "err", err)
		return ""
	}
	return s
}

func (r *Receiver) whoami(w http.ResponseWriter, req *http.Request) {
	var q whoami
	if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxNonceBody)).Decode(&q); err != nil || len(q.Nonce) != 32 {
		http.Error(w, "send a 16 byte hex nonce", http.StatusBadRequest)
		return
	}
	secret := r.secret()
	if secret == "" {
		http.Error(w, "receiver has no secret", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(whoami{Proof: Proof(secret, q.Nonce)})
}

func (r *Receiver) LastActivity() time.Time {
	return time.Unix(0, r.last.Load())
}

func (r *Receiver) Touch() {
	r.last.Store(r.now().UnixNano())
}

func (r *Receiver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Receiver) export(ingest func([]byte) ([]string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.Touch()
		if !authorized(req.Header.Get("Authorization"), r.secret()) {
			http.Error(w, "missing or wrong bearer secret", http.StatusUnauthorized)
			return
		}
		if req.ContentLength > maxBodyBytes {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		media, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			http.Error(w, errUnsupported.Error(), http.StatusUnsupportedMediaType)
			return
		}
		var body io.Reader = http.MaxBytesReader(w, req.Body, maxBodyBytes)
		if req.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(body)
			if err != nil {
				http.Error(w, "body is not gzip", http.StatusBadRequest)
				return
			}
			defer zr.Close()
			body = io.LimitReader(zr, maxBodyBytes+1)
		}
		raw, err := io.ReadAll(body)
		if err != nil || len(raw) > maxBodyBytes {
			http.Error(w, "body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		sessions, err := ingest(raw)
		if err != nil {
			r.log("rejected OTLP export", "path", req.URL.Path, "err", err)
			http.Error(w, "body is not OTLP JSON", http.StatusBadRequest)
			return
		}
		if r.OnUsage != nil {
			for _, s := range sessions {
				r.OnUsage(s)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}
}

func (r *Receiver) ingestLogs(raw []byte) ([]string, error) {
	reqs, err := ParseLogs(raw)
	if err != nil {
		return nil, err
	}
	bySession := map[string][]APIRequest{}
	for _, q := range reqs {
		bySession[q.Session] = append(bySession[q.Session], q)
	}
	return update(r, bySession, func(u *SessionUsage, items []APIRequest) bool {
		changed := false
		for _, q := range items {
			changed = u.addRequest(q) || changed
		}
		return changed
	})
}

func (r *Receiver) ingestMetrics(raw []byte) ([]string, error) {
	points, err := ParseMetrics(raw)
	if err != nil {
		return nil, err
	}
	bySession := map[string][]MetricPoint{}
	for _, p := range points {
		bySession[p.Session] = append(bySession[p.Session], p)
	}
	return update(r, bySession, func(u *SessionUsage, items []MetricPoint) bool {
		for _, p := range items {
			u.addPoint(p)
		}
		return len(items) > 0
	})
}

func update[T any](r *Receiver, bySession map[string][]T, apply func(*SessionUsage, []T) bool) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var changed []string
	var errs []error
	for session, items := range bySession {
		if !sessionPattern.MatchString(session) || r.Known == nil || !r.Known(session) {
			continue
		}
		u, err := r.Store.Load(session)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !apply(&u, items) {
			continue
		}
		if err := r.Store.Save(u); err != nil {
			errs = append(errs, fmt.Errorf("save usage of %s: %w", session, err))
			continue
		}
		changed = append(changed, session)
	}
	slices.Sort(changed)
	if len(errs) > 0 {
		r.log("usage not saved", "err", errors.Join(errs...))
	}
	return changed, nil
}

func (r *Receiver) log(msg string, args ...any) {
	if r.Logger != nil {
		r.Logger.Warn(msg, args...)
	}
}
