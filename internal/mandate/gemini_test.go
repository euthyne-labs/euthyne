package mandate

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func geminiTestPaths(t *testing.T) GeminiPaths {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	return GeminiPaths{
		Home:           home,
		GeminiDir:      filepath.Join(home, ".gemini"),
		SystemSettings: filepath.Join(root, "system", "settings.json"),
		SystemDefaults: filepath.Join(root, "system", "system-defaults.json"),
		TrustedFolders: filepath.Join(home, ".gemini", "trustedFolders.json"),
		ProjectDir:     filepath.Join(root, "project"),
	}
}

func writeGemini(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGeminiLayersFollowTheCLIPrecedence(t *testing.T) {
	p := geminiTestPaths(t)
	writeGemini(t, p.SystemDefaults, `{"tools": {"allowed": ["glob"], "exclude": ["web_fetch"]}}`)
	writeGemini(t, p.UserSettings(), `{"tools": {"allowed": ["read_file"], "exclude": ["write_file"], "confirmationRequired": ["replace"]}}`)
	writeGemini(t, filepath.Join(p.ProjectDir, ".gemini", "settings.json"), `{"tools": {"allowed": ["run_shell_command"]}}`)
	writeGemini(t, p.SystemSettings, `{"tools": {"exclude": ["google_web_search"]}, "security": {"folderTrust": {"enabled": false}}}`)
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Allow, []string{"run_shell_command"}) || !slices.Equal(c.Ask, []string{"replace"}) {
		t.Fatalf("allow %v ask %v: the highest layer that sets a list replaces the others", c.Allow, c.Ask)
	}
	if !slices.Equal(c.Deny, []string{"google_web_search", "write_file", "web_fetch"}) {
		t.Fatalf("deny %v: tools.exclude is a union of every layer", c.Deny)
	}
	var ids []string
	for _, s := range c.Sources {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"system", "user", "system-defaults", "project"}) || c.Incomplete {
		t.Fatalf("sources %v incomplete %v", ids, c.Incomplete)
	}
}

func TestGeminiProjectTrust(t *testing.T) {
	p := geminiTestPaths(t)
	writeGemini(t, filepath.Join(p.ProjectDir, ".gemini", "settings.json"), `{"tools": {"allowed": ["run_shell_command"]}}`)
	cases := []struct {
		name    string
		folders string
		trusted bool
	}{
		{"no trust file", "", false},
		{"trusted folder", `{"` + p.ProjectDir + `": "TRUST_FOLDER"}`, true},
		{"trusted parent of a sibling", `{"` + filepath.Join(filepath.Dir(p.ProjectDir), "other") + `": "TRUST_PARENT"}`, true},
		{"longer rule distrusts", `{"` + filepath.Dir(p.ProjectDir) + `": "TRUST_FOLDER", "` + p.ProjectDir + `": "DO_NOT_TRUST"}`, false},
		{"another folder", `{"/elsewhere": "TRUST_FOLDER"}`, false},
		{"comments", "// mine\n{\"" + p.ProjectDir + "\": \"TRUST_FOLDER\" /* yes */}", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.folders != "" {
				writeGemini(t, p.TrustedFolders, c.folders)
			} else {
				_ = os.Remove(p.TrustedFolders)
			}
			got, err := p.Capture()
			if err != nil {
				t.Fatal(err)
			}
			if applied := slices.Equal(got.Allow, []string{"run_shell_command"}); applied != c.trusted || got.Incomplete == c.trusted {
				t.Fatalf("project settings applied %v incomplete %v, want applied %v", applied, got.Incomplete, c.trusted)
			}
		})
	}
	p.TrustWorkspace = true
	_ = os.Remove(p.TrustedFolders)
	if got, _ := p.Capture(); !slices.Equal(got.Allow, []string{"run_shell_command"}) {
		t.Fatal("GEMINI_CLI_TRUST_WORKSPACE did not trust the project")
	}
}

func TestGeminiBrokenSettingsAreIncomplete(t *testing.T) {
	p := geminiTestPaths(t)
	writeGemini(t, p.UserSettings(), `{"tools": {"allowed": ["read_file"]`)
	c, err := p.Capture()
	if err != nil || !c.Incomplete || len(c.Allow) != 0 {
		t.Fatalf("broken user settings: %+v %v", c, err)
	}
}

func TestStripJSONComments(t *testing.T) {
	in := "{\n  // a\n  \"u\": \"http://x/*y*/\", /* b */ \"q\": \"a\\\"//b\"\n}"
	want := "{\n  \n  \"u\": \"http://x/*y*/\",   \"q\": \"a\\\"//b\"\n}"
	if got := string(stripJSONComments([]byte(in))); got != want {
		t.Fatalf("stripJSONComments =\n%q\nwant\n%q", got, want)
	}
}
