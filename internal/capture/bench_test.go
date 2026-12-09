package capture

import (
	"context"
	"testing"
	"time"

	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/otel"
)

func BenchmarkRecordPostToolUse(b *testing.B) {
	repo := newRepo(b)
	cfg := testConfig(b, repo)
	raw := payload(b, map[string]any{"cwd": repo, "hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_use_id": "toolu_b", "tool_input": map[string]any{"command": "npm run test && git status"}})
	if _, err := Record(context.Background(), cfg, raw); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Record(context.Background(), cfg, raw); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMandateAndUsagePerHook(b *testing.B) {
	repo := newRepo(b)
	cfg := testConfig(b, repo)
	if _, err := Record(context.Background(), cfg, payload(b, map[string]any{"cwd": repo, "hook_event_name": "SessionStart"})); err != nil {
		b.Fatal(err)
	}
	session, err := cfg.sessions().Load("sess-1")
	if err != nil {
		b.Fatal(err)
	}
	paths := cfg.Claude
	paths.ProjectDir = repo
	in := mandate.ResolveInput{Org: "local", Human: "euthyne:usr_01K9TEST0001", Device: session.Device, Session: "sess-1", Harness: "claude-code", HookMode: "default",
		Paths: paths, Key: session.Key, Cert: session.Cert, CommitKey: session.SaltKey, NotAfter: session.NotAfter, Now: time.Now(), Random: cfg.Random}
	input := map[string]any{"command": "npm run test && git status"}
	b.ResetTimer()
	for b.Loop() {
		cur, err := cfg.mandates().Resolve(in)
		if err != nil {
			b.Fatal(err)
		}
		mandate.Evaluate(&cur.Subject, mandate.ActionInput{Tool: "Bash", Input: input, Cwd: repo, ProjectDir: repo, Mode: "default"})
		if _, _, _, err := cfg.usage().Effective("sess-1"); err != nil {
			b.Fatal(err)
		}
		if _, err := otel.EnsureRunning(cfg.Home, time.Now(), func() error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}
