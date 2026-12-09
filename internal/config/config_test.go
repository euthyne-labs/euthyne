package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveLoadEnroll(t *testing.T) {
	home := t.TempDir()
	if _, err := Load(home); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Load before init: err = %v", err)
	}
	c := Config{Org: "acme", Human: "github:42"}
	c.Enroll(Repo{Root: "/src/app", Remote: "https://github.com/acme/app.git"})
	c.Enroll(Repo{Root: "/src/app", Remote: "https://github.com/acme/app2.git"})
	if len(c.Repos) != 1 {
		t.Fatalf("re-enrolling duplicated the repo: %+v", c.Repos)
	}
	if err := Save(home, c); err != nil {
		t.Fatal(err)
	}
	got, err := Load(home)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := got.RepoFor("/src/app")
	if !ok || r.Remote != "https://github.com/acme/app2.git" || got.Org != "acme" || got.Human != "github:42" {
		t.Fatalf("round trip lost data: %+v", got)
	}
	if _, ok := got.RepoFor("/src/other"); ok {
		t.Fatal("RepoFor matched a repo that was never enrolled")
	}
}

func TestLoadRejectsWritableConfig(t *testing.T) {
	home := t.TempDir()
	if err := Save(home, Config{Org: "acme"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(home, fileName), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(home); err == nil {
		t.Fatal("Load accepted a world-writable config")
	}
}

func TestValidate(t *testing.T) {
	bad := []Config{
		{Org: ""},
		{Org: "../x"},
		{Org: strings.Repeat("a", 200)},
		{Org: "acme", Human: "maxime"},
		{Org: "acme", Repos: []Repo{{Root: "relative/path"}}},
		{Org: "acme", Repos: []Repo{{Root: "/a/../b"}}},
		{Org: "acme", Server: "ftp://example.com"},
		{Org: "acme", Server: "https://user:pw@example.com"},
	}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Fatalf("Validate accepted %+v", c)
		}
	}
}

func TestSanitizeRemote(t *testing.T) {
	cases := map[string]string{
		"https://user:ghp_secret@github.com/a/b.git":     "https://github.com/a/b.git",
		"https://github.com/a/b.git?token=ghp_secret#x":  "https://github.com/a/b.git",
		"ssh://git@github.com/a/b.git":                   "ssh://github.com/a/b.git",
		"git@github.com:a/b.git":                         "git@github.com:a/b.git",
		"https://oauth2:glpat-secret@gitlab.com/a/b.git": "https://gitlab.com/a/b.git",
	}
	for in, want := range cases {
		got, err := SanitizeRemote(in)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("SanitizeRemote(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, "secret") {
			t.Fatalf("credential survived in %q", got)
		}
	}
}

func TestServerMustUseHTTPSOutsideLoopback(t *testing.T) {
	for _, ok := range []string{"https://api.euthyne.com", "http://127.0.0.1:8080", "http://localhost:18089", "http://[::1]:9000"} {
		if err := CheckServer(ok); err != nil {
			t.Fatalf("CheckServer(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"http://api.euthyne.com", "http://10.0.0.5:8080", "http://localhost.evil.com", "ftp://x", "https://u:p@x.com", "https://"} {
		if err := CheckServer(bad); err == nil {
			t.Fatalf("CheckServer(%q) accepted", bad)
		}
		if err := (Config{Org: "acme", Server: bad}).Validate(); err == nil {
			t.Fatalf("Validate accepted server %q", bad)
		}
	}
}

func TestConsentIsPerOrgAndVersion(t *testing.T) {
	c := Config{Org: "acme"}
	if c.Consented() {
		t.Fatal("consent without a record")
	}
	c.Consent = &Consent{Org: "acme", Version: ConsentVersion, Surface: ConsentCLI, AcceptedAt: "2026-10-12T10:00:00Z"}
	if !c.Consented() {
		t.Fatal("recorded consent not honoured")
	}
	for _, other := range []Consent{{Org: "other", Version: ConsentVersion}, {Org: "acme", Version: "2026-01-01"}} {
		c.Consent = &other
		if c.Consented() {
			t.Fatalf("consent %+v accepted for org acme at version %s", other, ConsentVersion)
		}
	}
	if err := (Config{Org: "acme", OTel: &OTel{Port: 70000}}).Validate(); err == nil {
		t.Fatal("out of range otel port accepted")
	}
}

func TestRemotePathNormalisesEveryRemoteForm(t *testing.T) {
	for remote, want := range map[string]string{
		"git@github.com:Euthyne-Labs/App-Euthyne.git":      "github.com/euthyne-labs/app-euthyne",
		"https://github.com/euthyne-labs/app-euthyne.git":  "github.com/euthyne-labs/app-euthyne",
		"https://github.com/euthyne-labs/app-euthyne/":     "github.com/euthyne-labs/app-euthyne",
		"ssh://git@github.com:22/euthyne-labs/app-euthyne": "github.com/euthyne-labs/app-euthyne",
		"https://gitlab.example.com/group/sub/project.git": "gitlab.example.com/group/sub/project",
		"/srv/git/project.git":                             "",
		"file:///srv/git/project.git":                      "",
		"":                                                 "",
	} {
		if got := RemotePath(remote); got != want {
			t.Fatalf("RemotePath(%q) = %q, want %q", remote, got, want)
		}
	}
}

func TestRemotePatternsEnrolMatchingRepositories(t *testing.T) {
	c := Config{Org: "acme", Repos: []Repo{{Root: "/src/one", Remote: "git@github.com:acme/one.git"}}, RemotePatterns: []string{"github.com/euthyne-labs/*"}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if r, ok := c.Covers("/src/one", ""); !ok || r.Remote != "git@github.com:acme/one.git" {
		t.Fatalf("enrolled root not covered: %+v %v", r, ok)
	}
	if r, ok := c.Covers("/src/app", "git@github.com:euthyne-labs/app-euthyne.git"); !ok || r.Root != "/src/app" || r.Remote != "git@github.com:euthyne-labs/app-euthyne.git" {
		t.Fatalf("matching remote not covered: %+v %v", r, ok)
	}
	if r, ok := c.Covers("/src/tok", "https://user:secret@github.com/euthyne-labs/tok.git"); !ok || strings.Contains(r.Remote, "secret") {
		t.Fatalf("credential survived in a pattern-enrolled remote: %+v %v", r, ok)
	}
	for _, remote := range []string{"git@github.com:verana-labs/verana-frontend.git", "git@github.com:euthyne-labs/app-euthyne/extra.git", "https://evil.com/github.com/euthyne-labs/x.git", ""} {
		if _, ok := c.Covers("/src/other", remote); ok {
			t.Fatalf("remote %q covered", remote)
		}
	}
}

func TestValidateRejectsBadRemotePatterns(t *testing.T) {
	for _, bad := range []string{"", "*", "github.com", "https://github.com/acme/*", "github.com/acme/[", "git@github.com:acme/*", "GitHub.com/acme/*", "github.com/acme/* "} {
		if err := (Config{Org: "acme", RemotePatterns: []string{bad}}).Validate(); err == nil {
			t.Fatalf("Validate accepted pattern %q", bad)
		}
	}
	if err := (Config{Org: "acme", UserHooks: &UserHooks{Settings: "relative/settings.json"}}).Validate(); err == nil {
		t.Fatal("Validate accepted a relative user settings path")
	}
}
