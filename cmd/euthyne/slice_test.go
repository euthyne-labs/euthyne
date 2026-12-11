package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func euthyne(t *testing.T, stdin string, args ...string) cliResult {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, strings.NewReader(stdin), &stdout, &stderr)
	return cliResult{code: code, stdout: stdout.String(), stderr: stderr.String()}
}

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

type bodyRecorder struct {
	mu     sync.Mutex
	bodies [][]byte
	next   http.Handler
}

func (b *bodyRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	b.bodies = append(b.bodies, body)
	b.mu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(body))
	b.next.ServeHTTP(w, r)
}

func newSliceRepo(t *testing.T) string {
	t.Helper()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	gitRun(t, repo, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("slice\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitRun(t, repo, "add", ".")
	gitRun(t, repo, "commit", "-q", "-m", "init")
	gitRun(t, repo, "remote", "add", "origin", "https://ci:ghp_slice_token@github.com/euthyne-labs/slice.git")
	return repo
}

func TestCLIErrors(t *testing.T) {
	existing, err := filepath.Abs("slice_test.go")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile}
	cases := map[string]struct {
		args []string
		code int
		want string
	}{
		"verify missing file":    {append([]string{"verify", filepath.Join(home, "nope.json")}, global...), exitCannot, "read receipt"},
		"verify no trusted key":  {append([]string{"verify", existing}, global...), exitCannot, "no trusted log key"},
		"hook before init":       {append([]string{"hook", "claude-code"}, global...), 0, ""},
		"hook unknown harness":   {append([]string{"hook", "cursor"}, global...), 0, ""},
		"init without token":     {append([]string{"init"}, global...), 1, ""},
		"unknown keystore":       {[]string{"init", "--home", home, "--keystore", "vault"}, 1, ""},
		"unknown command":        {[]string{"frobnicate"}, 1, "unknown command"},
		"sync before init":       {append([]string{"sync"}, global...), 1, "not initialized"},
		"verify with bad key":    {append([]string{"verify", existing, "--log-key", "nonsense"}, global...), exitCannot, "parse log key"},
		"bench needs one run":    {[]string{"bench", "hook", "--runs", "0"}, 1, "--runs"},
		"init outside of a repo": {append([]string{"init", "--token", "x"}, global...), 1, ""},
	}
	t.Chdir(t.TempDir())
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := euthyne(t, "{}", tc.args...)
			if res.code != tc.code {
				t.Fatalf("exit %d, want %d: %s%s", res.code, tc.code, res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, tc.want) {
				t.Fatalf("stderr %q lacks %q", res.stderr, tc.want)
			}
			if tc.code != 0 && !strings.HasPrefix(res.stderr, "✗ ") {
				t.Fatalf("error line lacks the ✗ glyph: %q", res.stderr)
			}
		})
	}
}

type enrolled struct {
	repo   string
	home   string
	global []string
}

type enrolServer interface {
	endpoint() string
	logKey() string
	token(t *testing.T, human string) string
}

func enrolledMachine(t *testing.T, srv enrolServer) enrolled {
	t.Helper()
	repo := newSliceRepo(t)
	home := t.TempDir()
	global := []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.logKey()}
	token := srv.token(t, "")
	t.Chdir(repo)
	if res := euthyne(t, "", append([]string{"init", "--yes", "--accept-recording", "--server", srv.endpoint(), "--token", token}, global...)...); res.code != 0 {
		t.Fatalf("init: %s%s", res.stdout, res.stderr)
	}
	return enrolled{repo: repo, home: home, global: global}
}

func (m enrolled) hook(t *testing.T, session, event string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"session_id": session, "cwd": m.repo, "hook_event_name": event})
	if err != nil {
		t.Fatal(err)
	}
	if res := euthyne(t, string(raw), append([]string{"hook", "claude"}, m.global...)...); res.code != 0 {
		t.Fatalf("hook: %s%s", res.stdout, res.stderr)
	}
}

func TestInitRefusesPlainHTTP(t *testing.T) {
	repo := newSliceRepo(t)
	t.Chdir(repo)
	res := euthyne(t, "", "init", "--yes", "--accept-recording", "--home", t.TempDir(), "--keystore", keystoreFile, "--server", "http://api.example.com", "--token", "eut_enr_x")
	if res.code == 0 || !strings.Contains(res.stderr, "https") {
		t.Fatalf("init over plain http: exit %d %s%s", res.code, res.stdout, res.stderr)
	}
}
