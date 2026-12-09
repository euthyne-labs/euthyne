package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/receipt"
)

func TestModelFromTheTranscriptTail(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	projects := filepath.Join(cfg.Claude.UserDir, "projects", "p")
	if err := os.MkdirAll(projects, 0o700); err != nil {
		t.Fatal(err)
	}
	transcript := filepath.Join(projects, "sess-1.jsonl")
	lines := []string{
		`{"type":"user","message":{"role":"user","content":"hi"}}`,
		`{"type":"assistant","message":{"model":"claude-opus-5","content":[]}}`,
		`{"type":"assistant","message":{"model":"<synthetic>","content":[]}}`,
		`{"type":"user","message":{"content":"the model is \"model\": \"fake\""}}`,
	}
	if err := os.WriteFile(transcript, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "UserPromptSubmit", "transcript_path": transcript, "prompt": "x"})
	if a.Model.ID != "claude-opus-5" || a.Model.Source != receipt.ModelSourceTranscript {
		t.Fatalf("model %+v", a.Model)
	}
	outside := filepath.Join(t.TempDir(), "elsewhere.jsonl")
	if err := os.WriteFile(outside, []byte(lines[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := transcriptModel(outside, cfg.Claude.UserDir); got != "" {
		t.Fatalf("read a transcript outside the Claude projects dir: %q", got)
	}
	if got := transcriptModel(filepath.Join(projects, "..", "..", "..", "x.jsonl"), cfg.Claude.UserDir); got != "" {
		t.Fatal("followed a path out of the projects dir")
	}
}

func TestTimestampsOnEveryAction(t *testing.T) {
	repo := newRepo(t)
	cfg := testConfig(t, repo)
	a, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "duration_ms": 1500})
	now := cfg.Now().UTC()
	if a.OccurredAt != now.Format("2006-01-02T15:04:05.000Z") {
		t.Fatalf("occurred_at %q", a.OccurredAt)
	}
	if a.Tool.StartedAt != now.Add(-1500*time.Millisecond).Format("2006-01-02T15:04:05.000Z") {
		t.Fatalf("started_at %q", a.Tool.StartedAt)
	}
	stop, _ := record(t, cfg, map[string]any{"cwd": repo, "hook_event_name": "Stop"})
	if stop.OccurredAt == "" {
		t.Fatal("no timestamp on a turn end")
	}
}

func TestInitTestReceipt(t *testing.T) {
	cfg := testConfig(t)
	rec, err := RecordTest(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := statementOf(t, rec.Path)
	a := st.Predicate
	if !a.Test || a.Event != EventTest || a.Harness.Name != "euthyne-cli" || !strings.HasPrefix(a.Session.ID, "init-test-") || a.Session.ID != rec.Session {
		t.Fatalf("test receipt %+v", a)
	}
	if cfg.sessions().Exists(rec.Session) {
		t.Fatal("the test session key was kept")
	}
}
