package mandate

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestCursorWatchesWorkspaceTrustMarkers(t *testing.T) {
	dir := t.TempDir()
	p := CursorPaths{CursorDir: filepath.Join(dir, ".cursor"), ProjectDir: filepath.Join(dir, "repo")}
	marker := filepath.Join(p.CursorDir, "projects", "repo", ".workspace-trusted")
	if slices.Contains(p.Watched(), marker) {
		t.Fatal("a marker that does not exist yet is watched")
	}
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte(`{"workspacePath":"`+p.ProjectDir+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Watched(), marker) {
		t.Fatalf("trusting the workspace changes what the mandate captures, so %s must be watched: %v", marker, p.Watched())
	}
}
