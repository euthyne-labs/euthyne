package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/spf13/cobra"
)

const hookBudget = 50 * time.Millisecond

func newBenchCmd(_ *globals) *cobra.Command {
	bench := &cobra.Command{
		Use:    "bench",
		Short:  "Measure local performance",
		Hidden: true,
	}
	var runs int
	hook := &cobra.Command{
		Use:   "hook",
		Short: "Time euthyne hook claude-code end to end against a scratch repository and Claude Code settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) (err error) {
			if runs < 1 {
				return errors.New("--runs must be at least 1")
			}
			scratch, err := os.MkdirTemp("", "euthyne-bench-*")
			if err != nil {
				return fmt.Errorf("create scratch dir: %w", err)
			}
			defer func() { err = errors.Join(err, os.RemoveAll(scratch)) }()
			tool, start, err := benchHook(cmd.Context(), scratch, runs)
			if err != nil {
				return err
			}
			u := newUI(cmd.OutOrStdout())
			u.ok("SessionStart %s %s", percentiles(start), u.muted("(target p95 < 200 ms, mandate capture and signing included)"))
			line := fmt.Sprintf("PostToolUse %s %s", percentiles(tool), u.muted("(budget p95 < 50 ms, file keystore, mandate check and usage join included)"))
			if p95(tool) > hookBudget {
				u.warn("%s", line)
				return exitError{code: 1}
			}
			u.ok("%s", line)
			return nil
		},
	}
	hook.Flags().IntVar(&runs, "runs", 200, "number of hook invocations")
	bench.AddCommand(hook)
	return bench
}

func percentiles(d []time.Duration) string {
	slices.Sort(d)
	at := func(p int) time.Duration { return d[(len(d)*p+99)/100-1] }
	return fmt.Sprintf("p50 %s · p95 %s · p99 %s · max %s over %d runs", ms(d[len(d)*50/100]), ms(at(95)), ms(at(99)), ms(d[len(d)-1]), len(d))
}

func p95(d []time.Duration) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[(len(s)*95+99)/100-1]
}

func benchSettings(claudeDir, repo string) error {
	var allow []string
	for _, c := range []string{"npm run test", "npm run lint", "npm run build", "go test", "go vet", "git status", "git diff", "git log", "git add", "git commit", "make", "pnpm test", "cargo test", "ls", "cat", "rg", "fd", "jq", "node", "python3"} {
		allow = append(allow, "Bash("+c+" *)", "Bash("+c+":*)")
	}
	allow = append(allow, "Edit(/src/**)", "Read(~/notes/**)", "WebFetch(domain:*.github.com)", "mcp__github__get_*")
	files := map[string]any{
		filepath.Join(claudeDir, "settings.json"): map[string]any{
			"permissions": map[string]any{"allow": allow, "deny": []string{"Bash(rm -rf *)", "Read(./.env)", "Read(secrets/**)"}, "defaultMode": "default"},
			"env":         map[string]string{"ANTHROPIC_API_KEY": "bench-not-a-key"},
		},
		filepath.Join(repo, ".claude", "settings.json"):       map[string]any{"permissions": map[string]any{"ask": []string{"Bash(git push *)"}}},
		filepath.Join(repo, ".claude", "settings.local.json"): map[string]any{"permissions": map[string]any{"allow": []string{"Bash(npm run test:*)"}}},
		filepath.Join(repo, ".mcp.json"):                      map[string]any{"mcpServers": map[string]any{"github": map[string]any{"command": "github-mcp"}}},
		filepath.Join(claudeDir, ".claude.json"):              map[string]any{"mcpServers": map[string]any{"memory": map[string]any{"command": "memory-mcp"}}},
	}
	for path, v := range files {
		raw, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("encode bench settings: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return fmt.Errorf("create bench settings dir: %w", err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return fmt.Errorf("write bench settings: %w", err)
		}
	}
	return nil
}

func benchHook(ctx context.Context, scratch string, runs int) ([]time.Duration, []time.Duration, error) {
	repo, err := filepath.EvalSymlinks(scratch)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve scratch dir: %w", err)
	}
	claudeDir := filepath.Join(repo, "claude-config")
	repo = filepath.Join(repo, "repo")
	home := filepath.Join(scratch, "home")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		return nil, nil, fmt.Errorf("create scratch repo: %w", err)
	}
	target := filepath.Join(repo, "src", "main.go")
	if err := os.WriteFile(target, []byte("package main\n"), 0o600); err != nil {
		return nil, nil, fmt.Errorf("write scratch file: %w", err)
	}
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"add", "."},
		{"-c", "user.name=bench", "-c", "user.email=bench@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "bench"},
	} {
		if out, err := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			return nil, nil, fmt.Errorf("git %v: %w: %s", args, err, out)
		}
	}
	if err := benchSettings(claudeDir, repo); err != nil {
		return nil, nil, err
	}
	enrolled, err := capture.Enroll(ctx, repo)
	if err != nil {
		return nil, nil, err
	}
	device, err := keys.LoadOrCreateDevice(keys.FileStore{Dir: filepath.Join(home, "keys")}, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cfg := config.Config{
		Org:     "bench",
		Device:  device.Fingerprint(),
		Consent: &config.Consent{Org: "bench", Version: config.ConsentVersion, Surface: config.ConsentCLI, AcceptedAt: time.Now().UTC().Format(time.RFC3339)},
		OTel:    &config.OTel{Port: otel.DefaultPort},
	}
	cfg.Enroll(enrolled)
	if err := config.Save(home, cfg); err != nil {
		return nil, nil, err
	}
	for _, lock := range []string{otel.LockFile, syncLockName} {
		unlock, held, err := otel.TryLock(filepath.Join(home, lock))
		if err != nil {
			return nil, nil, fmt.Errorf("hold %s for the bench: %w", lock, err)
		}
		if !held {
			return nil, nil, fmt.Errorf("hold %s for the bench: held by another process", lock)
		}
		defer func() { _ = unlock() }()
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("locate euthyne binary: %w", err)
	}
	env := append(os.Environ(), "CLAUDE_CONFIG_DIR="+claudeDir, "CLAUDE_PROJECT_DIR="+repo)
	run := func(payload map[string]any) (time.Duration, error) {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, fmt.Errorf("encode bench payload: %w", err)
		}
		cmd := exec.CommandContext(ctx, exe, "hook", harnessClaudeCode, "--home", home, "--keystore", keystoreFile)
		cmd.Stdin, cmd.Env = bytes.NewReader(raw), env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		start := time.Now()
		err = cmd.Run()
		elapsed := time.Since(start)
		if err != nil {
			return 0, fmt.Errorf("%w: %s", err, stderr.String())
		}
		return elapsed, nil
	}
	starts := make([]time.Duration, 0, max(runs/4, 20))
	for i := range cap(starts) {
		d, err := run(map[string]any{"session_id": fmt.Sprintf("bench-start-%d", i), "cwd": repo, "hook_event_name": "SessionStart", "source": "startup", "model": "claude-sonnet-5"})
		if err != nil {
			return nil, nil, fmt.Errorf("SessionStart run %d: %w", i+1, err)
		}
		starts = append(starts, d)
	}
	tools := make([]time.Duration, 0, runs)
	for range runs {
		d, err := run(map[string]any{
			"session_id":      "bench-session",
			"transcript_path": filepath.Join(home, "transcript.jsonl"),
			"cwd":             repo,
			"permission_mode": "default",
			"hook_event_name": "PostToolUse",
			"tool_name":       "Bash",
			"tool_input":      map[string]any{"command": "npm run test -- --watch=false && git status", "description": "Run tests"},
			"tool_response":   map[string]any{"stdout": "ok", "stderr": "", "interrupted": false},
			"tool_use_id":     "toolu_bench",
			"duration_ms":     3,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("hook run %d: %w", len(tools)+1, err)
		}
		tools = append(tools, d)
	}
	return tools, starts, nil
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}
