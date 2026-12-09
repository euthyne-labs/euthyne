package anchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
	"github.com/transparency-dev/formats/log"
)

const (
	DefaultStampEvery   = 30 * time.Minute
	DefaultUpgradeEvery = time.Hour
	DefaultGiveUpAfter  = 48 * time.Hour
	DefaultMinCalendars = 2
	submitTimeout       = 15 * time.Second
	retryAfter          = 5 * time.Minute
	pendingAlertAfter   = 12 * time.Hour
	nonceLen            = 16
)

type Log interface {
	Checkpoint(ctx context.Context) (*log.Checkpoint, []byte, error)
	InclusionProof(ctx context.Context, index, size uint64) ([][]byte, error)
}

type HeaderSource interface {
	Header(ctx context.Context, height uint64) (ots.Header, error)
}

type Config struct {
	Log          Log
	Dir          string
	Calendars    []string
	MinCalendars int
	UpgradeFrom  Allowlist
	Headers      HeaderSource
	HTTP         *http.Client
	StampEvery   time.Duration
	UpgradeEvery time.Duration
	GiveUpAfter  time.Duration
	Logger       *slog.Logger
	Now          func() time.Time
	Random       io.Reader
	Changed      func(size uint64)
}

type Service struct {
	cfg   Config
	store store

	work    sync.Mutex
	mu      sync.RWMutex
	records []Record
}

func New(cfg Config) (*Service, error) {
	if cfg.Log == nil {
		return nil, errors.New("anchoring needs the log")
	}
	if len(cfg.Calendars) == 0 {
		return nil, errors.New("anchoring needs at least one calendar")
	}
	if cfg.MinCalendars <= 0 {
		cfg.MinCalendars = DefaultMinCalendars
	}
	if cfg.MinCalendars > len(cfg.Calendars) {
		return nil, fmt.Errorf("anchoring needs %d calendars but only %d are configured", cfg.MinCalendars, len(cfg.Calendars))
	}
	if len(cfg.UpgradeFrom) == 0 {
		return nil, errors.New("anchoring needs the calendar hosts upgrades may come from")
	}
	if cfg.Headers == nil {
		return nil, errors.New("anchoring needs block header sources to confirm attestations")
	}
	if cfg.UpgradeEvery <= 0 {
		cfg.UpgradeEvery = DefaultUpgradeEvery
	}
	if cfg.GiveUpAfter <= 0 {
		cfg.GiveUpAfter = DefaultGiveUpAfter
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: submitTimeout}
	}
	s := &Service{cfg: cfg, store: store{dir: cfg.Dir}}
	if err := s.store.init(); err != nil {
		return nil, err
	}
	records, err := s.store.load()
	if err != nil {
		return nil, err
	}
	s.records = records
	return s, nil
}

func (s *Service) Records() []Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.records)
}

func (s *Service) Run(ctx context.Context) {
	if s.cfg.StampEvery <= 0 {
		return
	}
	nextStamp, nextUpgrade := s.cfg.Now(), s.cfg.Now()
	if records := s.Records(); len(records) > 0 {
		nextStamp = records[len(records)-1].StampedAt.Add(s.cfg.StampEvery)
	}
	for {
		now := s.cfg.Now()
		if !now.Before(nextStamp) {
			nextStamp = now.Add(s.cfg.StampEvery)
			if _, _, err := s.Stamp(ctx); err != nil {
				s.cfg.Logger.Error("anchor stamp failed", "err", err)
				nextStamp = now.Add(min(retryAfter, s.cfg.StampEvery))
			}
		}
		if !now.Before(nextUpgrade) {
			nextUpgrade = now.Add(s.cfg.UpgradeEvery)
			if _, err := s.Upgrade(ctx); err != nil {
				s.cfg.Logger.Warn("anchor upgrade incomplete", "err", err)
			}
		}
		wake := nextStamp
		if nextUpgrade.Before(wake) {
			wake = nextUpgrade
		}
		timer := time.NewTimer(max(wake.Sub(s.cfg.Now()), time.Second))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *Service) Stamp(ctx context.Context) (Record, bool, error) {
	s.work.Lock()
	defer s.work.Unlock()
	cp, note, err := s.cfg.Log.Checkpoint(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, fmt.Errorf("read checkpoint to stamp: %w", err)
	}
	if cp.Size == 0 {
		return Record{}, false, nil
	}
	if records := s.Records(); len(records) > 0 && records[len(records)-1].Size >= cp.Size {
		return Record{}, false, nil
	}
	sum := sha256.Sum256(note)
	f, err := ots.NewFile(ots.OpSHA256, sum[:])
	if err != nil {
		return Record{}, false, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(s.cfg.Random, nonce); err != nil {
		return Record{}, false, fmt.Errorf("draw stamp nonce: %w", err)
	}
	salted, err := f.Timestamp.Do(ots.Append(nonce))
	if err != nil {
		return Record{}, false, err
	}
	tip, err := salted.Do(ots.SHA256())
	if err != nil {
		return Record{}, false, err
	}
	answered, err := s.submit(ctx, tip)
	if err != nil {
		return Record{}, false, fmt.Errorf("stamp checkpoint %d: %w", cp.Size, err)
	}
	proof, err := f.MarshalBinary()
	if err != nil {
		return Record{}, false, fmt.Errorf("encode anchor proof: %w", err)
	}
	if err := s.store.putCheckpoint(cp.Size, note); err != nil {
		return Record{}, false, err
	}
	if err := s.store.putProof(cp.Size, proof); err != nil {
		return Record{}, false, err
	}
	rec := Record{Size: cp.Size, Status: StatusPending, StampedAt: s.cfg.Now().UTC(), Calendars: answered}
	if err := s.commit(func(records []Record) []Record { return append(records, rec) }); err != nil {
		return Record{}, false, err
	}
	s.cfg.Logger.Info("checkpoint stamped", "size", cp.Size, "calendars", len(answered))
	s.changed(cp.Size)
	return rec, true, nil
}

func (s *Service) submit(ctx context.Context, tip *ots.Timestamp) ([]string, error) {
	type result struct {
		url   string
		stamp *ots.Timestamp
		err   error
	}
	results := make(chan result, len(s.cfg.Calendars))
	for _, url := range s.cfg.Calendars {
		go func() {
			callCtx, cancel := context.WithTimeout(ctx, submitTimeout)
			defer cancel()
			stamp, err := Calendar{URL: url, HTTP: s.cfg.HTTP}.Submit(callCtx, tip.Msg)
			results <- result{url: url, stamp: stamp, err: err}
		}()
	}
	var answered []string
	var errs []error
	for range s.cfg.Calendars {
		r := <-results
		if r.err == nil {
			r.err = s.checkSubmission(r.url, tip.Msg, r.stamp)
		}
		if r.err == nil {
			r.err = tip.Merge(r.stamp)
		}
		if r.err != nil {
			errs = append(errs, r.err)
			continue
		}
		answered = append(answered, r.url)
	}
	slices.Sort(answered)
	if len(answered) < s.cfg.MinCalendars {
		return nil, fmt.Errorf("%d of %d calendars answered, need %d: %w", len(answered), len(s.cfg.Calendars), s.cfg.MinCalendars, errors.Join(errs...))
	}
	for _, err := range errs {
		s.cfg.Logger.Warn("calendar did not take the stamp", "err", err)
	}
	return answered, nil
}

func (s *Service) checkSubmission(url string, digest []byte, stamp *ots.Timestamp) error {
	if !bytes.Equal(stamp.Msg, digest) {
		return fmt.Errorf("calendar %s answered a timestamp for another digest", url)
	}
	all := stamp.All()
	if len(all) == 0 {
		return fmt.Errorf("calendar %s answered a timestamp without attestations", url)
	}
	for _, at := range all {
		if !at.Attestation.IsPending() {
			return fmt.Errorf("calendar %s answered %s to a submission, want only pending attestations", url, at.Attestation)
		}
		if !s.cfg.UpgradeFrom.Allows(at.Attestation.URI) {
			return fmt.Errorf("calendar %s points to %s, outside the upgrade allowlist", url, at.Attestation.URI)
		}
	}
	return nil
}

func (s *Service) Upgrade(ctx context.Context) (int, error) {
	s.work.Lock()
	defer s.work.Unlock()
	var errs []error
	var updated []Record
	settled := 0
	for _, rec := range s.Records() {
		if rec.Status != StatusPending {
			continue
		}
		next, err := s.upgrade(ctx, rec)
		if err != nil {
			errs = append(errs, fmt.Errorf("checkpoint %d: %w", rec.Size, err))
		}
		if next != nil {
			updated = append(updated, *next)
			if next.Status != StatusPending {
				settled++
			}
		}
	}
	if len(updated) > 0 {
		err := s.commit(func(records []Record) []Record {
			for _, u := range updated {
				i := slices.IndexFunc(records, func(r Record) bool { return r.Size == u.Size })
				records[i] = u
			}
			return records
		})
		if err != nil {
			return 0, err
		}
		for i := len(updated) - 1; i >= 0; i-- {
			if updated[i].Status != StatusPending {
				s.changed(updated[i].Size)
				break
			}
		}
	}
	return settled, errors.Join(errs...)
}

func (s *Service) upgrade(ctx context.Context, rec Record) (*Record, error) {
	raw, err := s.store.proof(rec.Size)
	if err != nil {
		return nil, err
	}
	f, err := ots.ParseFile(raw)
	if err != nil {
		return nil, fmt.Errorf("stored anchor proof: %w", err)
	}
	note, err := s.store.checkpoint(rec.Size)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(note)
	if f.HashOp != ots.OpSHA256 || !bytes.Equal(f.Digest(), sum[:]) {
		return nil, fmt.Errorf("stored anchor proof does not commit to checkpoint %d", rec.Size)
	}
	next := rec
	merged := false
	var errs []error
	if block, err := s.checkBlocks(ctx, f.Timestamp); err != nil {
		errs = append(errs, err)
	} else if block != nil {
		next.Status, next.Height, next.BlockHash, next.AnchoredAt, next.Reason = StatusComplete, block.height, block.hash, block.time, ""
		s.cfg.Logger.Info("checkpoint anchored", "size", rec.Size, "height", next.Height)
		return &next, nil
	}
	for _, at := range f.Timestamp.All() {
		if !at.Attestation.IsPending() {
			continue
		}
		uri := at.Attestation.URI
		if !s.cfg.UpgradeFrom.Allows(uri) {
			s.cfg.Logger.Warn("skipping a calendar outside the upgrade allowlist", "calendar", uri)
			continue
		}
		upgraded, err := Calendar{URL: uri, HTTP: s.cfg.HTTP}.Timestamp(ctx, at.Msg)
		if errors.Is(err, ErrPending) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		block, err := s.checkBlocks(ctx, upgraded)
		if err != nil {
			errs = append(errs, fmt.Errorf("calendar %s: %w", uri, err))
			continue
		}
		if block == nil {
			continue
		}
		if err := f.Timestamp.Find(at.Msg).Merge(upgraded); err != nil {
			return nil, fmt.Errorf("merge upgrade from %s: %w", uri, err)
		}
		merged = true
		if next.Status != StatusComplete || block.height < next.Height {
			next.Status, next.Height, next.BlockHash, next.AnchoredAt = StatusComplete, block.height, block.hash, block.time
		}
	}
	next.Reason = ""
	if len(errs) > 0 && !merged {
		next.Reason = errors.Join(errs...).Error()
	}
	if merged {
		proof, err := f.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("encode upgraded proof: %w", err)
		}
		if err := s.store.putProof(rec.Size, proof); err != nil {
			return nil, err
		}
		s.cfg.Logger.Info("checkpoint anchored", "size", rec.Size, "height", next.Height)
		return &next, errors.Join(errs...)
	}
	age := s.cfg.Now().Sub(rec.StampedAt)
	if age > s.cfg.GiveUpAfter {
		next.Status = StatusFailed
		s.cfg.Logger.Error("anchor proof failed: no attestation in time", "size", rec.Size, "age", age.Round(time.Minute).String())
		return &next, errors.Join(errs...)
	}
	if age > pendingAlertAfter {
		s.cfg.Logger.Warn("anchor proof still pending", "size", rec.Size, "age", age.Round(time.Minute).String())
	}
	if next.Reason != rec.Reason {
		return &next, errors.Join(errs...)
	}
	return nil, errors.Join(errs...)
}

type verifiedBlock struct {
	height uint64
	hash   string
	time   time.Time
}

func (s *Service) checkBlocks(ctx context.Context, upgraded *ots.Timestamp) (*verifiedBlock, error) {
	var best *verifiedBlock
	for _, at := range upgraded.All() {
		if !at.Attestation.IsBitcoin() {
			continue
		}
		h, err := s.cfg.Headers.Header(ctx, at.Attestation.Height)
		if err != nil {
			return nil, fmt.Errorf("header of block %d not checked: %w", at.Attestation.Height, err)
		}
		if err := at.Attestation.VerifyHeader(at.Msg, h); err != nil {
			return nil, err
		}
		block := &verifiedBlock{height: at.Attestation.Height, hash: h.Hash(), time: h.Time()}
		if best == nil || block.height < best.height {
			best = block
		}
	}
	return best, nil
}

func (s *Service) commit(edit func([]Record) []Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := edit(slices.Clone(s.records))
	if err := s.store.save(next); err != nil {
		return err
	}
	s.records = next
	return nil
}

func (s *Service) changed(size uint64) {
	if s.cfg.Changed != nil {
		s.cfg.Changed(size)
	}
}
