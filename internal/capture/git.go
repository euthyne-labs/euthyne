package capture

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const maxBlobBytes = 16 << 20

var gitEnvAllowlist = []string{"PATH", "HOME", "TMPDIR", "DEVELOPER_DIR"}

type repoState struct {
	Root   string
	Branch string
	Head   string
}

type gitResult struct {
	stdout string
	stderr string
	code   int
	err    error
}

func Enroll(ctx context.Context, dir string) (config.Repo, error) {
	root := runGit(ctx, dir, "rev-parse", "--show-toplevel")
	rootPath, inRepo, err := toplevel(root, dir)
	if err != nil {
		return config.Repo{}, err
	}
	if !inRepo {
		return config.Repo{}, fmt.Errorf("%s is not inside a git repository", dir)
	}
	remote, err := optionalOutput(runGit(ctx, rootPath, "config", "--get", "remote.origin.url"), "git config remote.origin.url")
	if err != nil {
		return config.Repo{}, err
	}
	remote, err = config.SanitizeRemote(remote)
	if err != nil {
		return config.Repo{}, err
	}
	return config.Repo{Root: rootPath, Remote: remote}, nil
}

func originRemote(ctx context.Context, root string) string {
	remote, err := optionalOutput(runGit(ctx, root, "config", "--get", "remote.origin.url"), "git config remote.origin.url")
	if err != nil {
		return ""
	}
	return remote
}

func readRepo(ctx context.Context, dir string) (repoState, bool, error) {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return repoState{}, false, malformed("hook cwd is not a readable directory (%d bytes, value withheld)", len(dir))
	}
	if st, inRepo, ok := readRepoFiles(dir); ok {
		return st, inRepo, nil
	}
	return readRepoWithGit(ctx, dir)
}

func readRepoFiles(dir string) (repoState, bool, bool) {
	root, gitDir, found := findGitDir(dir)
	if !found {
		return repoState{}, false, root == ""
	}
	common := gitDir
	if raw, err := os.ReadFile(filepath.Join(gitDir, "commondir")); err == nil {
		common = strings.TrimSpace(string(raw))
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitDir, common)
		}
	}
	if _, err := os.Stat(filepath.Join(common, "reftable")); err == nil {
		return repoState{}, false, false
	}
	head, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return repoState{}, false, false
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return repoState{}, false, false
	}
	st := repoState{Root: resolved}
	value := strings.TrimSpace(string(head))
	ref, symbolic := strings.CutPrefix(value, "ref: ")
	if !symbolic {
		if !headPattern.MatchString(value) {
			return repoState{}, false, false
		}
		st.Head = value
		return st, true, true
	}
	st.Branch = strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/")
	sha, ok := resolveRef(gitDir, common, ref)
	if !ok {
		return repoState{}, false, false
	}
	st.Head = sha
	return st, true, true
}

func findGitDir(dir string) (string, string, bool) {
	d := filepath.Clean(dir)
	for {
		dotGit := filepath.Join(d, ".git")
		info, err := os.Lstat(dotGit)
		switch {
		case err == nil && info.IsDir():
			return d, dotGit, true
		case err == nil && info.Mode().IsRegular():
			raw, err := os.ReadFile(dotGit)
			target, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "gitdir: ")
			if err != nil || !ok {
				return d, "", false
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(d, target)
			}
			return d, filepath.Clean(target), true
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return d, "", false
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", "", false
		}
		d = parent
	}
}

func resolveRef(gitDir, common, ref string) (string, bool) {
	for range 5 {
		if !strings.HasPrefix(ref, "refs/") || strings.Contains(ref, "..") {
			return "", false
		}
		var raw []byte
		var err error
		for _, base := range []string{gitDir, common} {
			if raw, err = os.ReadFile(filepath.Join(base, filepath.FromSlash(ref))); err == nil {
				break
			}
		}
		if err != nil {
			return packedRef(common, ref)
		}
		value := strings.TrimSpace(string(raw))
		next, symbolic := strings.CutPrefix(value, "ref: ")
		if !symbolic {
			return value, headPattern.MatchString(value)
		}
		ref = next
	}
	return "", false
}

func packedRef(common, ref string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(common, "packed-refs"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		sha, name, ok := strings.Cut(strings.TrimSpace(line), " ")
		if ok && name == ref && headPattern.MatchString(sha) {
			return sha, true
		}
	}
	return "", true
}

func readRepoWithGit(ctx context.Context, dir string) (repoState, bool, error) {
	cmds := [][]string{
		{"rev-parse", "--show-toplevel"},
		{"symbolic-ref", "-q", "--short", "HEAD"},
		{"rev-parse", "-q", "--verify", "HEAD"},
	}
	results := make([]gitResult, len(cmds))
	var wg sync.WaitGroup
	for i, args := range cmds {
		wg.Go(func() { results[i] = runGit(ctx, dir, args...) })
	}
	wg.Wait()

	root, inRepo, err := toplevel(results[0], dir)
	if err != nil || !inRepo {
		return repoState{}, false, err
	}
	branch, err := optionalOutput(results[1], "git symbolic-ref HEAD")
	if err != nil {
		return repoState{}, false, err
	}
	head, err := optionalOutput(results[2], "git rev-parse HEAD")
	if err != nil {
		return repoState{}, false, err
	}
	return repoState{Root: root, Branch: branch, Head: head}, true, nil
}

func toplevel(r gitResult, dir string) (string, bool, error) {
	if errors.Is(r.err, exec.ErrNotFound) {
		return "", false, nil
	}
	if r.err != nil {
		return "", false, fmt.Errorf("git rev-parse in %s: %w", dir, r.err)
	}
	if r.code != 0 {
		if strings.Contains(r.stderr, "not a git repository") {
			return "", false, nil
		}
		return "", false, fmt.Errorf("git rev-parse in %s exited %d", dir, r.code)
	}
	root, err := filepath.EvalSymlinks(r.stdout)
	if err != nil {
		return "", false, fmt.Errorf("resolve repository root: %w", err)
	}
	return root, true, nil
}

func optionalOutput(r gitResult, what string) (string, error) {
	if r.err != nil {
		return "", fmt.Errorf("%s: %w", what, r.err)
	}
	switch r.code {
	case 0:
		return r.stdout, nil
	case 1:
		return "", nil
	}
	return "", fmt.Errorf("%s exited %d", what, r.code)
}

func runGit(ctx context.Context, dir string, args ...string) gitResult {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = gitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := gitResult{stdout: strings.TrimSpace(stdout.String()), stderr: strings.TrimSpace(stderr.String())}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.code = exitErr.ExitCode()
		return res
	}
	res.err = err
	return res
}

func gitEnv() []string {
	env := []string{"LC_ALL=C", "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0"}
	for _, key := range gitEnvAllowlist {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func blobSHA(path string) (string, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("stat touched file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxBlobBytes {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read touched file: %w", err)
	}
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil)), nil
}
