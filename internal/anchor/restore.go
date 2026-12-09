package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/anchor/ots"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

const RestoredUnchecked = "restored from the mirror without checking block headers"

var ErrHeaderNotChecked = errors.New("block header not checked")

func Restore(ctx context.Context, dir, from string, notes map[uint64][]byte, headers HeaderSource, now time.Time) ([]Record, error) {
	if empty, err := fsutil.EmptyOrMissing(dir); err != nil {
		return nil, err
	} else if !empty {
		return nil, fmt.Errorf("%s is not empty: anchors are only restored into an empty directory", dir)
	}
	sizes, err := mirroredSizes(from, notes)
	if err != nil {
		return nil, err
	}
	if len(sizes) == 0 {
		return nil, errors.New("the mirror holds no anchored checkpoint")
	}
	s := store{dir: dir}
	if err := s.init(); err != nil {
		return nil, err
	}
	records := make([]Record, 0, len(sizes))
	for _, size := range sizes {
		proof, err := os.ReadFile(filepath.Join(from, ProofPath(size)))
		if err != nil {
			return nil, fmt.Errorf("read the mirror's ots/%d.ots: %w", size, err)
		}
		rec, err := restoredRecord(ctx, size, notes[size], proof, headers, now)
		if err != nil {
			return nil, fmt.Errorf("ots/%d.ots: %w", size, err)
		}
		if err := s.putCheckpoint(size, notes[size]); err != nil {
			return nil, err
		}
		if err := s.putProof(size, proof); err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	if err := s.save(records); err != nil {
		return nil, err
	}
	return records, nil
}

func mirroredSizes(from string, notes map[uint64][]byte) ([]uint64, error) {
	proofs, err := os.ReadDir(filepath.Join(from, ProofsDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("list the mirror's anchor proofs: %w", err)
	}
	withProof := map[uint64]bool{}
	for _, e := range proofs {
		size, err := strconv.ParseUint(strings.TrimSuffix(e.Name(), ".ots"), 10, 64)
		if err != nil || e.IsDir() || ProofPath(size) != filepath.Join(ProofsDir, e.Name()) {
			return nil, fmt.Errorf("unexpected file ots/%s in the mirror", e.Name())
		}
		if _, ok := notes[size]; !ok {
			return nil, fmt.Errorf("the mirror holds ots/%d.ots without its checkpoint", size)
		}
		withProof[size] = true
	}
	sizes := make([]uint64, 0, len(notes))
	for size := range notes {
		if !withProof[size] {
			return nil, fmt.Errorf("the mirror holds checkpoints/%d without its proof ots/%d.ots", size, size)
		}
		sizes = append(sizes, size)
	}
	slices.Sort(sizes)
	return sizes, nil
}

func restoredRecord(ctx context.Context, size uint64, note, proof []byte, headers HeaderSource, now time.Time) (Record, error) {
	f, err := ots.ParseFile(proof)
	if err != nil {
		return Record{}, err
	}
	sum := sha256.Sum256(note)
	if f.HashOp != ots.OpSHA256 || !bytes.Equal(f.Digest(), sum[:]) {
		return Record{}, fmt.Errorf("not a proof for checkpoints/%d", size)
	}
	rec := Record{Size: size, Status: StatusPending, StampedAt: now.UTC(), Calendars: []string{}}
	var blocks []ots.Attested
	for _, at := range f.Timestamp.All() {
		switch {
		case at.Attestation.IsPending() && !slices.Contains(rec.Calendars, at.Attestation.URI):
			rec.Calendars = append(rec.Calendars, at.Attestation.URI)
		case at.Attestation.IsBitcoin():
			blocks = append(blocks, at)
		}
	}
	slices.Sort(rec.Calendars)
	if len(blocks) == 0 {
		return rec, nil
	}
	if headers == nil {
		rec.Reason = RestoredUnchecked
		return rec, nil
	}
	for _, at := range blocks {
		h, err := headers.Header(ctx, at.Attestation.Height)
		if err != nil {
			return Record{}, fmt.Errorf("%w: block %d: %w", ErrHeaderNotChecked, at.Attestation.Height, err)
		}
		if err := at.Attestation.VerifyHeader(at.Msg, h); err != nil {
			return Record{}, err
		}
		if rec.Status != StatusComplete || at.Attestation.Height < rec.Height {
			rec.Status, rec.Height, rec.BlockHash, rec.AnchoredAt = StatusComplete, at.Attestation.Height, h.Hash(), h.Time()
		}
	}
	return rec, nil
}
