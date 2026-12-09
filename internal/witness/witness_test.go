package witness

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestRecordAndLatest(t *testing.T) {
	s := Store{Path: filepath.Join(t.TempDir(), "checkpoints.json")}
	seen, err := s.Load("log.example/v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := seen.Latest(); ok {
		t.Fatal("empty store has a latest checkpoint")
	}
	seen.Roots[3] = []byte{3}
	seen.Roots[7] = []byte{7}
	if err := s.Save(seen); err != nil {
		t.Fatal(err)
	}
	again, err := s.Load("log.example/v1")
	if err != nil {
		t.Fatal(err)
	}
	size, root, ok := again.Latest()
	if !ok || size != 7 || !bytes.Equal(root, []byte{7}) {
		t.Fatalf("latest = %d %x %v", size, root, ok)
	}
	if _, err := s.Load("other.log/v1"); err == nil {
		t.Fatal("checkpoints of one log were reused for another")
	}
}
