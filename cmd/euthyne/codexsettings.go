package main

import (
	"fmt"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

const harnessCodex = "codex"

const codexConsent = `Codex: Euthyne also records what Codex does in the same repositories, the same way as above:
  - Codex hook events: session start and end, prompts, tool calls (Bash, apply_patch, MCP),
    permission requests, subagents and turn ends, with the same fields, hashes and git data
  - your Codex approval policy and sandbox mode, writable roots, network access, MCP server
    names and your execpolicy rules, from config.toml and rules files
  - tokens, read from the Codex session file each hook names (Codex reports no cost)
Codex runs a new hook only once you trust it, in /hooks.`

var codexAgent = agentSpec{
	harness:    harnessCodex,
	marker:     harnessCodex,
	label:      "Codex",
	events:     []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PermissionRequest", "SubagentStart", "SubagentStop", "Stop", "Interrupt", "SessionEnd"},
	timeouts:   map[string]int{"SessionEnd": 3, "Interrupt": 3},
	pre:        "PreToolUse",
	repoFile:   ".codex/hooks.json",
	backupName: "codex-hooks",
	trustHint:  "start codex in the repository, open /hooks and trust the Euthyne hooks (codex exec skips untrusted hooks)",
	consent:    codexConsent,
	userFile: func() (string, error) {
		paths, err := mandate.DefaultCodexPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserHooks(), nil
	},
	preview: codexPreview,
}

func codexPreview(root string) (string, error) {
	paths, err := mandate.DefaultCodexPaths(root)
	if err != nil {
		return "", err
	}
	c, err := paths.Capture()
	if err != nil {
		return "", err
	}
	mode := c.DefaultMode
	if mode == "" {
		mode = "not set in config.toml"
	}
	servers := make([]string, 0, len(c.MCPServers))
	for _, s := range c.MCPServers {
		servers = append(servers, s.Name)
	}
	mcp := "none"
	if len(servers) > 0 {
		mcp = strings.Join(servers, ", ")
	}
	line := fmt.Sprintf("approval %s · %d allow · %d prompt · %d forbidden · MCP %s · sandbox %s", mode, len(c.Allow), len(c.Ask), len(c.Deny), mcp, onOff(c.Sandbox.Enabled))
	if c.Incomplete {
		line += " · incomplete: a config or rules file could not be read, checks will read unknown"
	}
	return line, nil
}

func recordCodexHook(cmd *cobra.Command, g *globals, home string, trusted config.Config) error {
	paths, err := mandate.DefaultCodexPaths("")
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessCodex, capture.Config{Harness: capture.HarnessCodex, Codex: paths})
}
