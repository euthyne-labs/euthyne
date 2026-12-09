package anchor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

type Status string

const (
	StatusPending  Status = "pending"
	StatusComplete Status = "complete"
	StatusFailed   Status = "failed"
)

const (
	stateFile      = "state.json"
	CheckpointsDir = "checkpoints"
	ProofsDir      = "ots"
)

type Record struct {
	Size       uint64    `json:"size"`
	Status     Status    `json:"status"`
	StampedAt  time.Time `json:"stamped_at"`
	Calendars  []string  `json:"calendars"`
	Height     uint64    `json:"height,omitempty"`
	BlockHash  string    `json:"block_hash,omitempty"`
	AnchoredAt time.Time `json:"anchored_at,omitzero"`
	Reason     string    `json:"reason,omitempty"`
}

type state struct {
	Records []Record `json:"records"`
}

type store struct {
	dir string
}

func CheckpointPath(size uint64) string {
	return filepath.Join(CheckpointsDir, strconv.FormatUint(size, 10))
}

func ProofPath(size uint64) string {
	return filepath.Join(ProofsDir, strconv.FormatUint(size, 10)+".ots")
}

func (s store) init() error {
	for _, dir := range []string{s.dir, filepath.Join(s.dir, CheckpointsDir), filepath.Join(s.dir, ProofsDir)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create anchor dir %s: %w", dir, err)
		}
	}
	return nil
}

func (s store) load() ([]Record, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read anchor state: %w", err)
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("decode anchor state: %w", err)
	}
	for i := 1; i < len(st.Records); i++ {
		if st.Records[i].Size <= st.Records[i-1].Size {
			return nil, fmt.Errorf("anchor state is out of order at size %d", st.Records[i].Size)
		}
	}
	return st.Records, nil
}

func (s store) save(records []Record) error {
	raw, err := json.MarshalIndent(state{Records: records}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode anchor state: %w", err)
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(s.dir, stateFile), append(raw, '\n'), 0o644); err != nil {
		return fmt.Errorf("save anchor state: %w", err)
	}
	return nil
}

func (s store) checkpoint(size uint64) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, CheckpointPath(size)))
	if err != nil {
		return nil, fmt.Errorf("read anchored checkpoint %d: %w", size, err)
	}
	return raw, nil
}

func (s store) proof(size uint64) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.dir, ProofPath(size)))
	if err != nil {
		return nil, fmt.Errorf("read anchor proof %d: %w", size, err)
	}
	return raw, nil
}

func (s store) putCheckpoint(size uint64, note []byte) error {
	if err := fsutil.WriteFileAtomic(filepath.Join(s.dir, CheckpointPath(size)), note, 0o644); err != nil {
		return fmt.Errorf("save anchored checkpoint %d: %w", size, err)
	}
	return nil
}

func (s store) putProof(size uint64, proof []byte) error {
	if err := fsutil.WriteFileAtomic(filepath.Join(s.dir, ProofPath(size)), proof, 0o644); err != nil {
		return fmt.Errorf("save anchor proof %d: %w", size, err)
	}
	return nil
}
