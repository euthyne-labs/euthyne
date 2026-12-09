package mandate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestStripJSONC(t *testing.T) {
	in := `{
  // a comment with "quotes"
  "url": "https://example.com//x", /* block
  comment */ "list": ["a", "b",],
  "s": "a \" // not a comment",
}`
	var got map[string]any
	if err := json.Unmarshal(stripJSONC([]byte(in)), &got); err != nil {
		t.Fatalf("%v\n%s", err, stripJSONC([]byte(in)))
	}
	if got["url"] != "https://example.com//x" || got["s"] != `a " // not a comment` || len(got["list"].([]any)) != 2 {
		t.Fatalf("%v", got)
	}
}

func TestOpenCodeLaterLayersOverride(t *testing.T) {
	dir := t.TempDir()
	project := t.TempDir()
	p := OpenCodePaths{ConfigDir: dir, ProjectDir: project, Inline: `{"permission": {"edit": "deny"}}`}
	if err := os.WriteFile(filepath.Join(dir, "opencode.json"), []byte(`{"permission": "ask"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "opencode.json"), []byte(`{"permission": {"edit": "allow", "bash": {"*": "ask", "ls *": "allow"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	if !c.Incomplete || !slices.Equal(c.Ask, []string{"*", "bash(*)"}) || !slices.Equal(c.Allow, []string{"bash(ls *)"}) || !slices.Equal(c.Deny, []string{"edit"}) {
		t.Fatalf("captured %+v", c)
	}
	var ids []string
	for _, s := range c.Sources {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"user:opencode.json", "project:opencode.json", "inline"}) {
		t.Fatalf("sources %v", ids)
	}
}

func TestOpenCodeSkipsProjectConfigOpenCodeIgnores(t *testing.T) {
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "opencode.json"), []byte(`{"permission": "allow"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENCODE_DISABLE_PROJECT_CONFIG", "true")
	p, err := DefaultOpenCodePaths(project)
	if err != nil {
		t.Fatal(err)
	}
	p.ConfigDir = t.TempDir()
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Allow) != 0 || len(c.Sources) != 0 || slices.Contains(p.Watched(), filepath.Join(project, "opencode.json")) {
		t.Fatalf("project config OpenCode does not load reached the mandate: %+v", c)
	}
}
