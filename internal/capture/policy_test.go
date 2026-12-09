package capture

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/policy"
)

func TestPolicySeesThroughSymlinks(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	repo, secrets := filepath.Join(root, "repo"), filepath.Join(root, "secrets")
	for _, d := range []string{repo, secrets} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(secrets, "key"), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secrets, filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(secrets, "new"), filepath.Join(repo, "dangling")); err != nil {
		t.Fatal(err)
	}
	sub := policy.Subject{Enforcement: policy.ModeEnforce, OnUndecidable: policy.EffectDeny, DefaultEffect: policy.EffectAllow, Rules: []policy.Rule{
		{ID: "no-secrets", Effect: policy.EffectDeny, Match: "Edit(/" + secrets + "/**)", Reason: "Secrets stay put"},
		{ID: "no-secrets-read", Effect: policy.EffectDeny, Match: "Read(/" + secrets + "/**)", Reason: "Secrets stay put"},
	}}
	for _, c := range []struct{ tool, path string }{
		{"Read", filepath.Join(repo, "link", "key")},
		{"Read", "link/key"},
		{"Write", filepath.Join(repo, "link", "fresh", "file")},
		{"Write", filepath.Join(repo, "dangling")},
	} {
		checks := []mandate.ActionInput{{Tool: c.tool, Input: map[string]any{"file_path": c.path}, Cwd: repo, ProjectDir: repo}}
		in := policyInput(Config{}, event{mode: "default"}, checks, "")
		if d := policy.Decide(sub, in); d.Effect != policy.EffectDeny {
			t.Errorf("%s %s: %s by %s, want deny through the symlink", c.tool, c.path, d.Effect, d.Rule)
		}
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(repo, alias); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	relative := policy.Subject{Enforcement: policy.ModeEnforce, OnUndecidable: policy.EffectDeny, DefaultEffect: policy.EffectAllow, Rules: []policy.Rule{
		{ID: "no-local-secrets", Effect: policy.EffectDeny, Match: "Read(./secrets/**)", Reason: "Secrets stay put"},
	}}
	for _, p := range []string{"secrets/k", filepath.Join(alias, "secrets", "k"), filepath.Join(repo, "secrets", "k")} {
		checks := []mandate.ActionInput{{Tool: "Read", Input: map[string]any{"file_path": p}, Cwd: alias, ProjectDir: alias}}
		if d := policy.Decide(relative, policyInput(Config{}, event{mode: "default"}, checks, "")); d.Effect != policy.EffectDeny {
			t.Errorf("project behind a symlink, read %s: %s by %s, want deny", p, d.Effect, d.Rule)
		}
	}
	plain := []mandate.ActionInput{{Tool: "Read", Input: map[string]any{"file_path": filepath.Join(repo, "a.go")}, Cwd: repo, ProjectDir: repo}}
	if got := policyInput(Config{}, event{mode: "default"}, plain, "").Checks; len(got) != 1 {
		t.Errorf("a path without symlinks grew %d checks", len(got))
	}
}
