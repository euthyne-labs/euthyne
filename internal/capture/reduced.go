package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/jcs"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
)

const (
	malformedSession = "malformed"
	malformedEvent   = "Malformed"
	harnessCLI       = "euthyne-cli"
	EventTest        = "test"
	transcriptTail   = 256 << 10
)

var transcriptModelLine = regexp.MustCompile(`"model"\s*:\s*"`)

func rfc3339(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

func recordMalformed(ctx context.Context, cfg Config, raw []byte) (Recorded, error) {
	var probe struct {
		SessionID      string `json:"session_id"`
		CamelID        string `json:"sessionId"`
		ConversationID string `json:"conversation_id"`
		Event          string `json:"hook_event_name"`
		CWD            string `json:"cwd"`
	}
	_ = json.Unmarshal(raw, &probe)
	sessionID := probe.SessionID
	if cfg.Harness == harnessCursor && probe.ConversationID != "" {
		sessionID = probe.ConversationID
	}
	if sessionID == "" {
		sessionID = probe.CamelID
	}
	if keys.ValidateSessionID(sessionID) != nil {
		sessionID = malformedSession
	}
	cache := cfg.sessions()
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	if !cache.Enrolled(sessionID) && !cfg.dirCovered(ctx, probe.CWD) && !cfg.dirCovered(ctx, cfg.ProjectDir) && !cfg.dirCovered(ctx, cfg.HookDir) {
		return Recorded{}, ErrNotEnrolled
	}
	event := probe.Event
	if event == "" {
		event = cfg.Event
	}
	if !eventPattern.MatchString(event) {
		event = malformedEvent
	}
	now := cfg.Now()
	session, err := loadSession(cfg, cache, sessionID, now)
	if err != nil {
		return Recorded{}, err
	}
	harness := harnessClaudeCode
	if a, err := adapterFor(cfg.Harness); err == nil {
		harness = a.harness()
	}
	var rec Recorded
	entry, err := spool.Spool{Home: cfg.Home}.Append(session.Org, sessionID, func(st spool.State) (dsse.Envelope, spool.State, error) {
		id, err := receipt.NewID(now, cfg.Random)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		subject := receipt.Commit(session.SaltKey, id, "hook_payload_raw", raw)
		if len(raw) <= MaxPayloadBytes {
			if canonical, err := jcs.Canonicalize(raw); err == nil {
				subject = receipt.Commit(session.SaltKey, id, "hook_payload", canonical)
			}
		}
		model := st.Model
		if model.ID == "" {
			model = receipt.Model{ID: "unknown", Source: receipt.ModelSourceUnknown}
		}
		action := receipt.Action{
			ID:         id,
			Time:       now.UnixMilli(),
			OccurredAt: rfc3339(now),
			Notes:      []string{receipt.NoteMalformed},
			Org:        session.Org,
			Device:     session.Device,
			Human:      session.Human,
			Harness:    receipt.Harness{Name: harness},
			Model:      model,
			Session:    receipt.Session{ID: sessionID, Seq: st.Seq + 1, Prev: st.Prev, Cert: session.Cert},
			Event:      event,
			Check:      &receipt.Check{Result: mandate.ResultUnknown, Source: mandate.SourceNone, Reason: receipt.NoteMalformed},
			SaltKey:    receipt.SaltKey{ID: session.CommitmentKeyID, Epoch: receipt.CommitmentEpoch},
		}
		if current, err := cfg.mandates().Current(session.Org, sessionID); err == nil {
			action.Mandate = &current.Ref
		}
		env, digest, err := sign(session, []receipt.Subject{subject}, action)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		rec = Recorded{ID: id, Digest: digest, Session: sessionID}
		next := spool.State{Seq: st.Seq + 1, Prev: digest.String(), Model: st.Model, Head: st.Head, Usage: st.Usage, Harness: st.Harness}
		if next.Harness == "" {
			next.Harness = stateHarness(harness)
		}
		return env, next, nil
	})
	if err != nil {
		return Recorded{}, fmt.Errorf("record the malformed payload: %w", err)
	}
	rec.Seq, rec.Path = entry.Seq, entry.Path
	return rec, nil
}

func RecordTest(cfg Config) (Recorded, error) {
	if err := cfg.Trusted.Validate(); err != nil {
		return Recorded{}, fmt.Errorf("trusted config: %w", err)
	}
	if !cfg.Trusted.Consented() {
		return Recorded{}, ErrNoConsent
	}
	now := cfg.Now()
	suffix, err := receipt.NewULID("", now, cfg.Random)
	if err != nil {
		return Recorded{}, err
	}
	sessionID := "init-test-" + strings.ToLower(suffix)
	cache := cfg.sessions()
	session, err := loadSession(cfg, cache, sessionID, now)
	if err != nil {
		return Recorded{}, err
	}
	defer func() { _ = cache.Delete(sessionID) }()
	certDigest, err := receipt.DigestOf(session.Cert)
	if err != nil {
		return Recorded{}, err
	}
	var rec Recorded
	entry, err := spool.Spool{Home: cfg.Home}.Append(session.Org, sessionID, func(st spool.State) (dsse.Envelope, spool.State, error) {
		id, err := receipt.NewID(now, cfg.Random)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		action := receipt.Action{
			ID:         id,
			Time:       now.UnixMilli(),
			OccurredAt: rfc3339(now),
			Test:       true,
			Org:        session.Org,
			Device:     session.Device,
			Human:      session.Human,
			Harness:    receipt.Harness{Name: harnessCLI},
			Model:      receipt.Model{ID: "none", Source: receipt.ModelSourceUnknown},
			Session:    receipt.Session{ID: sessionID, Seq: st.Seq + 1, Prev: st.Prev, Cert: session.Cert},
			Event:      EventTest,
			Check:      &receipt.Check{Result: mandate.ResultUnknown, Source: mandate.SourceNone, Reason: mandate.ReasonNoAction},
			SaltKey:    receipt.SaltKey{ID: session.CommitmentKeyID, Epoch: receipt.CommitmentEpoch},
		}
		subjects := []receipt.Subject{{Name: "session_cert", Digest: map[string]string{"sha256": certDigest.String()}}}
		env, digest, err := sign(session, subjects, action)
		if err != nil {
			return dsse.Envelope{}, spool.State{}, err
		}
		rec = Recorded{ID: id, Digest: digest, Session: sessionID}
		return env, spool.State{Seq: st.Seq + 1, Prev: digest.String()}, nil
	})
	if err != nil {
		return Recorded{}, err
	}
	rec.Seq, rec.Path = entry.Seq, entry.Path
	return rec, nil
}

func transcriptModel(path, userDir string) string {
	if path == "" || userDir == "" || !strings.HasSuffix(path, ".jsonl") {
		return ""
	}
	clean := filepath.Clean(path)
	if !within(filepath.Join(userDir, "projects"), clean) {
		return ""
	}
	f, err := os.Open(clean)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	offset := max(info.Size()-transcriptTail, 0)
	buf := make([]byte, info.Size()-offset)
	if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	lines := bytes.Split(buf, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if !transcriptModelLine.Match(lines[i]) {
			continue
		}
		var entry struct {
			Type    string `json:"type"`
			Message struct {
				Model string `json:"model"`
			} `json:"message"`
		}
		if json.Unmarshal(lines[i], &entry) != nil || entry.Type != "assistant" {
			continue
		}
		if m := entry.Message.Model; m != "" && !strings.HasPrefix(m, "<") && validModel(m) == nil {
			return m
		}
	}
	return ""
}

func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "."
}
