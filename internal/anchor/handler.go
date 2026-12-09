package anchor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const maxAnchorReply = 1 << 20

func (s *Service) Handler(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ots/{file}", s.serveProof)
	mux.HandleFunc("GET /checkpoints/{size}", s.serveCheckpoint)
	mux.HandleFunc("GET /v1/log/anchor/{index}", s.serveAnchor)
	mux.Handle("/", next)
	return mux
}

func parseSize(s string) (uint64, bool) {
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil && strconv.FormatUint(n, 10) == s
}

func (s *Service) record(size uint64) (Record, bool) {
	for _, r := range s.Records() {
		if r.Size == size {
			return r, true
		}
	}
	return Record{}, false
}

func (s *Service) serveProof(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.PathValue("file"), ".ots")
	size, valid := parseSize(name)
	rec, found := s.record(size)
	if !ok || !valid || !found {
		http.NotFound(w, r)
		return
	}
	raw, err := s.store.proof(size)
	if err != nil {
		s.cfg.Logger.Error("serve anchor proof", "size", size, "err", err)
		http.Error(w, "anchor proof unavailable", http.StatusServiceUnavailable)
		return
	}
	cache := "public, max-age=60"
	if rec.Status == StatusComplete {
		cache = "public, max-age=31536000, immutable"
	}
	publicHeaders(w, "application/octet-stream", cache)
	_, _ = w.Write(raw)
}

func (s *Service) serveCheckpoint(w http.ResponseWriter, r *http.Request) {
	size, valid := parseSize(r.PathValue("size"))
	if _, found := s.record(size); !valid || !found {
		http.NotFound(w, r)
		return
	}
	raw, err := s.store.checkpoint(size)
	if err != nil {
		s.cfg.Logger.Error("serve anchored checkpoint", "size", size, "err", err)
		http.Error(w, "anchored checkpoint unavailable", http.StatusServiceUnavailable)
		return
	}
	publicHeaders(w, "text/plain; charset=utf-8", "public, max-age=31536000, immutable")
	_, _ = w.Write(raw)
}

func (s *Service) serveAnchor(w http.ResponseWriter, r *http.Request) {
	index, valid := parseSize(r.PathValue("index"))
	if !valid {
		writeAnchorJSON(w, http.StatusBadRequest, map[string]string{"error": "index must be a decimal log index"})
		return
	}
	rec, found := s.covering(index)
	if !found {
		writeAnchorJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("entry %d is not anchored yet", index)})
		return
	}
	proof, err := s.anchorFor(r.Context(), index, rec.Size)
	if err != nil {
		s.cfg.Logger.Error("serve anchor", "index", index, "size", rec.Size, "err", err)
		writeAnchorJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "anchor unavailable"})
		return
	}
	writeAnchorJSON(w, http.StatusOK, proof)
}

func (s *Service) anchorFor(ctx context.Context, index, size uint64) (receipt.AnchorProof, error) {
	note, err := s.store.checkpoint(size)
	if err != nil {
		return receipt.AnchorProof{}, err
	}
	proof, err := s.store.proof(size)
	if err != nil {
		return receipt.AnchorProof{}, err
	}
	inclusion, err := s.cfg.Log.InclusionProof(ctx, index, size)
	if err != nil {
		return receipt.AnchorProof{}, fmt.Errorf("inclusion proof for %d in %d: %w", index, size, err)
	}
	if inclusion == nil {
		inclusion = [][]byte{}
	}
	return receipt.AnchorProof{Checkpoint: string(note), Inclusion: inclusion, OTS: proof}, nil
}

func (s *Service) covering(index uint64) (Record, bool) {
	var pending *Record
	for _, r := range s.Records() {
		if r.Size <= index || r.Status == StatusFailed {
			continue
		}
		if r.Status == StatusComplete {
			return r, true
		}
		if pending == nil {
			pending = &r
		}
	}
	if pending == nil {
		return Record{}, false
	}
	return *pending, true
}

func publicHeaders(w http.ResponseWriter, contentType, cache string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cache)
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func writeAnchorJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"encode response failed"}`, http.StatusInternalServerError)
		return
	}
	publicHeaders(w, "application/json", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

func FetchProof(ctx context.Context, client *http.Client, base string, index uint64) (*receipt.AnchorProof, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/v1/log/anchor/"+strconv.FormatUint(index, 10), nil)
	if err != nil {
		return nil, fmt.Errorf("build anchor request: %w", err)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch anchor for entry %d: %w", index, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnchorReply))
	if err != nil {
		return nil, fmt.Errorf("read anchor for entry %d: %w", index, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, nil
	default:
		return nil, fmt.Errorf("fetch anchor for entry %d: server answered %d", index, resp.StatusCode)
	}
	var p receipt.AnchorProof
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("decode anchor for entry %d: %w", index, err)
	}
	if p.Inclusion == nil {
		p.Inclusion = [][]byte{}
	}
	return &p, nil
}
