package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestHookCommandPointsAtTheBinaryWhenPathDoesNot(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "local bin", "euthyne")
	other := filepath.Join(dir, "other", "euthyne")
	for _, p := range []string{exe, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "euthyne")
	if err := os.Symlink(exe, link); err != nil {
		t.Fatal(err)
	}
	found := func(p string) func(string) (string, error) {
		return func(string) (string, error) { return p, nil }
	}
	missing := func(string) (string, error) { return "", exec.ErrNotFound }

	cases := []struct {
		name     string
		exe      string
		lookPath func(string) (string, error)
		want     string
	}{
		{"on PATH", exe, found(exe), hookCommand},
		{"on PATH through a symlink", exe, found(link), hookCommand},
		{"not on PATH", exe, missing, "'" + exe + "' " + hookArgs},
		{"another euthyne first on PATH", exe, found(other), "'" + exe + "' " + hookArgs},
		{"a test or go run binary", filepath.Join(dir, "euthyne.test"), missing, hookCommand},
	}
	for _, c := range cases {
		if got := hookCommandFor(c.exe, c.lookPath); got != c.want {
			t.Errorf("%s: hookCommandFor = %q, want %q", c.name, got, c.want)
		}
	}
	if got := hookCommandFor("/home/dev/.local/bin/euthyne", missing); got != "/home/dev/.local/bin/euthyne "+hookArgs {
		t.Errorf("plain path quoted: %q", got)
	}
	if got := shellQuote("/tmp/it's/euthyne"); got != `'/tmp/it'\''s/euthyne'` {
		t.Errorf("shellQuote = %q", got)
	}
}
