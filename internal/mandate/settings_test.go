package mandate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const secretMarker = "MANDATE_SECRET_7f3a"

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixturePaths(t *testing.T) Paths {
	t.Helper()
	root := t.TempDir()
	p := Paths{
		Home:         filepath.Join(root, "home"),
		UserDir:      filepath.Join(root, "home", ".claude"),
		GlobalConfig: filepath.Join(root, "home", ".claude.json"),
		ManagedDir:   filepath.Join(root, "managed"),
		ProjectDir:   filepath.Join(root, "repo"),
	}
	writeJSON(t, filepath.Join(p.ManagedDir, "managed-settings.json"), map[string]any{
		"permissions": map[string]any{"deny": []string{"Bash(curl *)"}, "disableBypassPermissionsMode": "disable"},
		"env":         map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "Authorization=Bearer " + secretMarker},
	})
	writeJSON(t, filepath.Join(p.ManagedDir, "managed-settings.d", "10-extra.json"), map[string]any{
		"permissions": map[string]any{"deny": []string{"Read(//etc/shadow)"}},
	})
	writeJSON(t, p.UserSettings(), map[string]any{
		"apiKeyHelper": "/usr/local/bin/print-key " + secretMarker,
		"env":          map[string]string{"ANTHROPIC_API_KEY": secretMarker},
		"permissions":  map[string]any{"allow": []string{"Bash(npm run test:*)", "Read(/notes/**)"}, "defaultMode": "acceptEdits"},
		"sandbox":      map[string]any{"enabled": false, "network": map[string]any{"allowedDomains": []string{"registry.npmjs.org"}}},
	})
	writeJSON(t, filepath.Join(p.ProjectDir, ".claude", "settings.json"), map[string]any{
		"permissions":           map[string]any{"ask": []string{"Bash(git push *)"}, "allow": []string{"Bash(npm run test:*)"}, "defaultMode": "bypassPermissions"},
		"enabledMcpjsonServers": []string{"github"},
	})
	writeJSON(t, filepath.Join(p.ProjectDir, ".claude", "settings.local.json"), map[string]any{
		"permissions": map[string]any{"deny": []string{"Read(./.env)"}, "additionalDirectories": []string{"../shared"}},
		"env":         map[string]string{"GITHUB_TOKEN": "ghp_" + secretMarker},
	})
	writeJSON(t, filepath.Join(p.ProjectDir, ".mcp.json"), map[string]any{"mcpServers": map[string]any{
		"github": map[string]any{"command": "npx", "args": []string{"--token", secretMarker}, "env": map[string]string{"GITHUB_TOKEN": secretMarker}},
		"linear": map[string]any{"type": "http", "url": "https://mcp.linear.app/sse?key=" + secretMarker, "headers": map[string]string{"Authorization": secretMarker}},
	}})
	writeJSON(t, p.GlobalConfig, map[string]any{
		"oauthAccount": map[string]any{"accessToken": secretMarker},
		"mcpServers":   map[string]any{"memory": map[string]any{"command": "memory-server", "env": map[string]string{"KEY": secretMarker}}},
		"projects":     map[string]any{p.ProjectDir: map[string]any{"mcpServers": map[string]any{"pg": map[string]any{"type": "stdio", "command": "pg", "args": []string{secretMarker}}}}},
	})
	return p
}

func TestCaptureMergesScopesInPrecedence(t *testing.T) {
	p := fixturePaths(t)
	c, err := Capture(p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Deny, []string{"Read(//etc/shadow)", "Bash(curl *)", "Read(./.env)"}) {
		t.Fatalf("deny = %q", c.Deny)
	}
	if !slices.Equal(c.Allow, []string{"Bash(npm run test:*)", "Read(/notes/**)"}) || !slices.Equal(c.Ask, []string{"Bash(git push *)"}) {
		t.Fatalf("allow %q ask %q", c.Allow, c.Ask)
	}
	if c.DefaultMode != "acceptEdits" {
		t.Fatalf("defaultMode %q: bypassPermissions from project settings must not take effect", c.DefaultMode)
	}
	if !c.DisableBypass {
		t.Fatal("managed disableBypassPermissionsMode lost")
	}
	if !slices.Contains(c.Scoped, ScopedRule{Rule: "Read(/notes/**)", List: "allow", Scope: ScopeUser}) {
		t.Fatalf("scoped = %+v", c.Scoped)
	}
	var names []string
	for _, s := range c.MCPServers {
		names = append(names, s.Name+"/"+s.Transport+"/"+s.Source)
	}
	if !slices.Equal(names, []string{"github/stdio/project", "linear/http/project", "memory/stdio/user", "pg/stdio/local"}) {
		t.Fatalf("mcp servers = %q", names)
	}
	if !*c.MCPServers[0].Enabled || *c.MCPServers[1].Enabled {
		t.Fatal("project MCP approvals not applied")
	}
	if len(c.Sources) != 7 {
		t.Fatalf("sources read = %d", len(c.Sources))
	}
}

func TestMandateNeverCarriesSettingsSecrets(t *testing.T) {
	p := fixturePaths(t)
	s := Store{Home: t.TempDir()}
	in := testResolveInput(t, p)
	cur, err := s.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := s.Session("local", "sess-1")
	if err != nil || len(recs) != 1 {
		t.Fatalf("records %d, %v", len(recs), err)
	}
	for _, leak := range []string{secretMarker, "ANTHROPIC_API_KEY", "GITHUB_TOKEN", "apiKeyHelper", "print-key", "mcp.linear.app", "npx", "Authorization"} {
		if bytes.Contains(recs[0].Credential, []byte(leak)) {
			t.Fatalf("%q reached the mandate credential", leak)
		}
	}
	signed, err := Parse(recs[0].Credential)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Digest != cur.Ref.Digest || signed.Credential.CredentialSubject.Spend.Allowance != nil || signed.Credential.CredentialSubject.Spend.Merchants == nil {
		t.Fatalf("digest %s ref %s spend %+v", signed.Digest, cur.Ref.Digest, signed.Credential.CredentialSubject.Spend)
	}
	if len(signed.Credential.RelatedResource) != 7 || !strings.HasPrefix(signed.Credential.RelatedResource[0].DigestSRI, "sha256-") {
		t.Fatalf("related resources %+v", signed.Credential.RelatedResource)
	}
}

func testResolveInput(t *testing.T, p Paths) ResolveInput {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1760000000000).UTC()
	return ResolveInput{
		Org: "local", Human: "euthyne:usr_01K9TEST0001", Device: "sha256:dev", Session: "sess-1", Harness: "claude-code",
		Paths: p, Key: key, CommitKey: make([]byte, 32), Now: now, NotAfter: now.Add(receipt.MaxSessionTTL), Random: rand.Reader,
	}
}

func TestResolveVersionsOnModeAndSettingsChanges(t *testing.T) {
	p := fixturePaths(t)
	s := Store{Home: t.TempDir()}
	in := testResolveInput(t, p)
	first, err := s.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if first.Ref.Version != 1 || first.Subject.PermissionMode.Raw != "acceptEdits" || first.Subject.PermissionMode.Source != "settings" {
		t.Fatalf("v1 %+v mode %+v", first.Ref, first.Subject.PermissionMode)
	}
	in.HookMode = "acceptEdits"
	same, err := s.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if same.Created || same.Ref != first.Ref {
		t.Fatalf("a hook confirming the configured mode signed a new version: %+v", same.Ref)
	}
	in.HookMode = "plan"
	plan, err := s.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Ref.Version != 2 || plan.Subject.Previous == nil || *plan.Subject.Previous != first.Ref.Digest || plan.Subject.PermissionMode.Normalized != "plan" {
		t.Fatalf("mode switch: %+v previous %v", plan.Ref, plan.Subject.Previous)
	}
	in.HookMode = ""
	writeJSON(t, filepath.Join(p.ProjectDir, ".claude", "settings.local.json"), map[string]any{
		"permissions": map[string]any{"deny": []string{"Read(./.env)"}, "allow": []string{"Bash(make *)"}},
	})
	changed, err := s.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Ref.Version != 3 || !slices.Contains(changed.Subject.Rules.Allow, "Bash(make *)") || changed.Subject.PermissionMode.Raw != "plan" {
		t.Fatalf("settings change: %+v allow %q mode %+v", changed.Ref, changed.Subject.Rules.Allow, changed.Subject.PermissionMode)
	}
	writeJSON(t, filepath.Join(p.ProjectDir, ".claude", "settings.local.json"), map[string]any{
		"permissions": map[string]any{"deny": []string{"Read(./.env)"}, "allow": []string{"Bash(make *)"}},
		"env":         map[string]string{"FOO": "bar"},
	})
	touched, err := s.Resolve(in)
	if err != nil || touched.Created || touched.Ref.Version != 3 {
		t.Fatalf("an env-only edit signed a new version: %+v %v", touched.Ref, err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	in.Key = other
	resumed, err := s.Resolve(in)
	if err != nil || resumed.Ref.Version != 4 {
		t.Fatalf("a new session key must re-issue the mandate: %+v %v", resumed.Ref, err)
	}
	recs, err := s.Session("local", "sess-1")
	if err != nil || len(recs) != 4 {
		t.Fatalf("records %d %v", len(recs), err)
	}
	for i, r := range recs {
		signed, err := Parse(r.Credential)
		if err != nil {
			t.Fatalf("v%d: %v", i+1, err)
		}
		if i > 0 && *signed.Credential.CredentialSubject.Previous != recs[i-1].Digest {
			t.Fatalf("v%d previous does not chain", i+1)
		}
	}
}
