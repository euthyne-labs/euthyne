package mandate

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func layerFrom(t *testing.T, scope, id, path string) []Layer {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return []Layer{{Scope: scope, ID: id, Raw: raw}}
}

func sourcesOf(t *testing.T, p Paths) Sources {
	t.Helper()
	src := Sources{ProjectDir: p.ProjectDir}
	entries, _ := os.ReadDir(filepath.Join(p.ManagedDir, "managed-settings.d"))
	for _, e := range slices.Backward(entries) {
		src.Settings = append(src.Settings, layerFrom(t, ScopeManaged, "managed.d/"+e.Name(), filepath.Join(p.ManagedDir, "managed-settings.d", e.Name()))...)
	}
	src.Settings = append(src.Settings, layerFrom(t, ScopeManaged, "managed", filepath.Join(p.ManagedDir, "managed-settings.json"))...)
	src.Settings = append(src.Settings, layerFrom(t, ScopeLocal, "local", filepath.Join(p.ProjectDir, ".claude", "settings.local.json"))...)
	src.Settings = append(src.Settings, layerFrom(t, ScopeProject, "project", filepath.Join(p.ProjectDir, ".claude", "settings.json"))...)
	src.Settings = append(src.Settings, layerFrom(t, ScopeUser, "user", p.UserSettings())...)
	src.MCP = append(src.MCP, layerFrom(t, ScopeManaged, "mcp:managed", filepath.Join(p.ManagedDir, "managed-mcp.json"))...)
	src.MCP = append(src.MCP, layerFrom(t, ScopeProject, "mcp:project", filepath.Join(p.ProjectDir, ".mcp.json"))...)
	if global := layerFrom(t, ScopeUser, "global", p.GlobalConfig); global != nil {
		src.Global = &global[0]
	}
	return src
}

func overwrite(rel, body string) func(*testing.T, Paths) {
	return func(t *testing.T, p Paths) {
		t.Helper()
		path := filepath.Join(p.ProjectDir, rel)
		if user, ok := strings.CutPrefix(rel, "~/"); ok {
			path = filepath.Join(p.UserDir, user)
		}
		if managed, ok := strings.CutPrefix(rel, "managed/"); ok {
			path = filepath.Join(p.ManagedDir, managed)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCaptureSourcesMatchesCapture(t *testing.T) {
	cases := map[string]func(*testing.T, Paths){
		"fixture":                   func(*testing.T, Paths) {},
		"project settings not JSON": overwrite(".claude/settings.json", `{"permissions": {"allow": ["Bash(make *)"],}`),
		"allow written as a string": overwrite("~/settings.json", `{"permissions": {"allow": "Bash(git:*)", "deny": ["Bash(rm *)"]}}`),
		"second managed drop-in":    overwrite("managed/managed-settings.d/20-more.json", `{"permissions": {"deny": ["WebFetch"], "defaultMode": "plan"}}`),
		"local bypass ignored":      overwrite(".claude/settings.local.json", `{"permissions": {"defaultMode": "bypassPermissions", "allow": ["Edit(/src/**)"]}}`),
		"empty user settings":       overwrite("~/settings.json", ``),
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			p := fixturePaths(t)
			edit(t, p)
			want, err := Capture(p)
			if err != nil {
				t.Fatal(err)
			}
			got := CaptureSources(sourcesOf(t, p))
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("CaptureSources = %+v\nCapture = %+v", got, want)
			}
		})
	}
}

func TestCheckSettingsRejectsWhatCaptureIgnores(t *testing.T) {
	for raw, valid := range map[string]bool{
		`{"permissions": {"allow": ["Bash(git:*)"]}, "env": {"A": "b"}}`: true,
		`{"permissions": {"allow": "Bash(git:*)"}}`:                      false,
		`{"permissions": {"allow": ["Bash(git:*)"],}}`:                   false,
		`["Bash(git:*)"]`: false,
	} {
		if err := CheckSettings([]byte(raw)); (err == nil) != valid {
			t.Errorf("CheckSettings(%s) = %v", raw, err)
		}
		c := CaptureSources(Sources{Settings: []Layer{{Scope: ScopeUser, ID: "user", Raw: []byte(raw)}}})
		if valid != slices.Contains(c.Allow, "Bash(git:*)") {
			t.Errorf("%s: allow %q", raw, c.Allow)
		}
	}
}
