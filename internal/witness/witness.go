package witness

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

type Seen struct {
	Origin string            `json:"origin"`
	Roots  map[uint64][]byte `json:"roots"`
}

func (s Seen) Latest() (uint64, []byte, bool) {
	var size uint64
	var root []byte
	for n, r := range s.Roots {
		if n >= size {
			size, root = n, r
		}
	}
	return size, root, root != nil
}

type Store struct {
	Path string
}

func (s Store) Load(origin string) (Seen, error) {
	raw, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return Seen{Origin: origin, Roots: map[uint64][]byte{}}, nil
	}
	if err != nil {
		return Seen{}, fmt.Errorf("read seen checkpoints: %w", err)
	}
	var seen Seen
	if err := json.Unmarshal(raw, &seen); err != nil {
		return Seen{}, fmt.Errorf("decode seen checkpoints: %w", err)
	}
	if seen.Origin != origin {
		return Seen{}, fmt.Errorf("seen checkpoints belong to log %q, not %q", seen.Origin, origin)
	}
	if seen.Roots == nil {
		seen.Roots = map[uint64][]byte{}
	}
	return seen, nil
}

func (s Store) Save(seen Seen) error {
	raw, err := json.Marshal(seen)
	if err != nil {
		return fmt.Errorf("encode seen checkpoints: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(s.Path), err)
	}
	return fsutil.WriteFileAtomic(s.Path, raw, 0o600)
}
