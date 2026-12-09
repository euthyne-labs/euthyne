package capture

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadingGitFilesMatchesGit(t *testing.T) {
	plain := newRepo(t)
	if err := os.MkdirAll(filepath.Join(plain, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	detached := newRepo(t)
	git(t, detached, "checkout", "-q", "--detach")
	packed := newRepo(t)
	git(t, packed, "checkout", "-q", "-b", "feat/x")
	git(t, packed, "pack-refs", "--all", "--prune")
	empty, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git(t, empty, "init", "-q", "-b", "trunk")
	linked := filepath.Join(t.TempDir(), "linked")
	git(t, plain, "worktree", "add", "-q", "-b", "wt-branch", linked)
	sha256Repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	git(t, sha256Repo, "init", "-q", "-b", "main", "--object-format=sha256")
	if err := os.WriteFile(filepath.Join(sha256Repo, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, sha256Repo, "add", "f")
	git(t, sha256Repo, "commit", "-q", "-m", "x")

	for name, dir := range map[string]string{
		"plain": plain, "subdirectory": filepath.Join(plain, "a", "b"), "detached": detached, "packed refs": packed,
		"unborn branch": empty, "linked worktree": linked, "sha256 objects": sha256Repo, "outside": t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			want, wantIn, err := readRepoWithGit(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			got, gotIn, ok := readRepoFiles(dir)
			if !ok {
				t.Fatal("fell back to spawning git")
			}
			if got != want || gotIn != wantIn {
				t.Fatalf("files %+v in %v, git %+v in %v", got, gotIn, want, wantIn)
			}
		})
	}
}
