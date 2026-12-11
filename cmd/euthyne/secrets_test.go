package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnrolmentTokenFromEnvAndArgumentWarning(t *testing.T) {
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	srv := startFakeServer(t)
	for name, viaEnv := range map[string]bool{"env": true, "argument": false} {
		t.Run(name, func(t *testing.T) {
			repo := newSliceRepo(t)
			home := t.TempDir()
			token := srv.token(t, "")
			t.Chdir(repo)
			args := []string{"init", "--yes", "--accept-recording", "--no-otel", "--server", srv.url, "--home", home, "--keystore", keystoreFile}
			if viaEnv {
				t.Setenv("EUTHYNE_ENROL_TOKEN", token)
			} else {
				t.Setenv("EUTHYNE_ENROL_TOKEN", "")
				args = append(args, "--token", token)
			}
			res := euthyne(t, "", args...)
			if res.code != 0 {
				t.Fatalf("init: %s%s", res.stdout, res.stderr)
			}
			if strings.Contains(res.stdout+res.stderr, token) {
				t.Fatal("the enrolment token was echoed")
			}
			if warned := strings.Contains(res.stdout, "--token-stdin or EUTHYNE_ENROL_TOKEN"); warned == viaEnv {
				t.Fatalf("argument warning shown %v for %s", warned, name)
			}
			if b, _ := os.ReadFile(filepath.Join(home, "config.json")); bytes.Contains(b, []byte(token)) {
				t.Fatal("the enrolment token was written to the config")
			}
		})
	}
	t.Chdir(newSliceRepo(t))
	res := euthyne(t, "", "init", "--yes", "--accept-recording", "--no-otel", "--home", t.TempDir(), "--keystore", keystoreFile, "--token-stdin")
	if res.code == 0 || !strings.Contains(res.stderr, "no token on stdin") {
		t.Fatalf("empty stdin: %d %s", res.code, res.stderr)
	}
}
