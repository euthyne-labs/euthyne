package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/spf13/cobra"
)

const harnessDevin = "devin-desktop"

const devinConsent = `Devin Desktop: Euthyne also records what Cascade does in the same repositories, the same way as above:
  - Cascade hook events: prompts, file reads and writes, terminal commands, MCP calls and the end
    of each response, with the same fields, hashes and git data
  - the model name Devin Desktop reports, when it is a plain model identifier
Devin Desktop has no session end hook, so a Cascade conversation is never closed by a receipt: it
reads as ended once idle. Devin Desktop loads no hooks in Restricted Mode.`

var devinAgent = agentSpec{
	harness:    harnessDevin,
	marker:     harnessDevin,
	label:      "Devin Desktop",
	events:     []string{"pre_user_prompt", "post_read_code", "post_write_code", "post_run_command", "post_mcp_tool_use", "post_cascade_response"},
	flat:       true,
	cascade:    true,
	absolute:   true,
	repoFile:   ".devin/hooks.json",
	backupName: "devin-hooks",
	trustHint:  "trust the workspace, Devin Desktop loads no hooks in Restricted Mode",
	consent:    devinConsent,
	userFile: func() (string, error) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("locate home directory: %w", err)
		}
		return filepath.Join(home, ".codeium", "windsurf", "hooks.json"), nil
	},
	repoCheck: devinLegacyHooks,
}

func devinLegacyHooks(root string) error {
	legacy := filepath.Join(root, ".windsurf", "hooks.json")
	if !definesHooks(legacy) || definesHooks(filepath.Join(root, ".devin", "hooks.json")) {
		return nil
	}
	return fmt.Errorf("%s holds hooks that Devin Desktop stops running once .devin/hooks.json defines any: move them to .devin/hooks.json, or run euthyne init with --hooks user", legacy)
}

func definesHooks(path string) bool {
	if _, err := os.Stat(path); err != nil {
		return false
	}
	o, err := readObject(path)
	if err != nil {
		return true
	}
	raw, ok := o.get("hooks")
	if !ok {
		return false
	}
	hooks, err := parseObject(raw)
	if err != nil {
		return true
	}
	for _, m := range hooks {
		if entries, err := arrayValues(m.value); err != nil || len(entries) > 0 {
			return true
		}
	}
	return false
}

func recordDevinHook(cmd *cobra.Command, g *globals, home string, trusted config.Config) error {
	store, err := g.keyStore()
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), capture.MaxPayloadBytes+1))
	if err != nil {
		return fmt.Errorf("read hook payload: %w", err)
	}
	wd, _ := os.Getwd()
	rec, err := capture.Record(cmd.Context(), capture.Config{
		Home:    home,
		Keys:    store,
		Trusted: trusted,
		Harness: capture.HarnessDevin,
		HookDir: wd,
		Now:     time.Now,
		Random:  rand.Reader,
	}, raw)
	if errors.Is(err, capture.ErrNoConsent) || errors.Is(err, capture.ErrNotEnrolled) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Malformed != "" {
		noteMalformed(home, rec)
	}
	markSeen(home, harnessDevin)
	return afterRecord(home, g, trusted)
}
