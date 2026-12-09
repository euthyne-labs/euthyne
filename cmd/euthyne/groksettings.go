package main

import (
	"fmt"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

const (
	harnessGrok     = "grok-build"
	grokHookTimeout = 30
)

const grokConsent = `Grok Build: Euthyne also records what Grok Build does in the same repositories, the same way as above:
  - Grok Build hook events: session start and end, prompts, tool calls (shell, file edits and reads,
    search, web, MCP), permission denials, subagents and turn ends, with the same fields, hashes and git data
  - your Grok Build permission mode, allow, ask and deny rules, sandbox profile and MCP server names,
    from config.toml, managed_config.toml, requirements.toml and the Claude settings Grok Build reads
  - tokens, cost and model, read from the usage file Grok Build keeps for each session
Grok Build runs hooks in ~/.grok/hooks without asking; hooks in a repository run once you trust it.`

var grokEvents = []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied", "SubagentStart", "SubagentStop", "Stop", "StopFailure", "StopCancelled", "SessionEnd"}

var grokAgent = agentSpec{
	harness:    harnessGrok,
	marker:     harnessGrok,
	label:      "Grok Build",
	events:     grokEvents,
	timeouts:   grokTimeouts(),
	pre:        "PreToolUse",
	preArg:     true,
	repoFile:   ".grok/hooks/euthyne.json",
	backupName: "grok-hooks",
	trustHint:  "start grok in the repository and run /hooks-trust once, or launch it with --trust; until then Grok Build skips repository hooks",
	repoTrust:  true,
	consent:    grokConsent,
	userFile: func() (string, error) {
		paths, err := mandate.DefaultGrokPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserHooks(), nil
	},
	preview: grokPreview,
}

func grokTimeouts() map[string]int {
	t := make(map[string]int, len(grokEvents))
	for _, e := range grokEvents {
		t[e] = grokHookTimeout
	}
	return t
}

func grokPreview(root string) (string, error) {
	paths, err := mandate.DefaultGrokPaths(root)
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
	line := fmt.Sprintf("mode %s · %d allow · %d ask · %d deny · MCP %s · sandbox %s", mode, len(c.Allow), len(c.Ask), len(c.Deny), mcp, onOff(c.Sandbox.Enabled))
	if c.Incomplete {
		line += " · incomplete: a config file could not be read or uses rules tables, checks will read unknown"
	}
	return line, nil
}

func recordGrokHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, event string) error {
	raw, err := g.run.read(cmd)
	if err != nil {
		return fmt.Errorf("read hook payload: %w", err)
	}
	if capture.GrokTeardown(raw) {
		return nil
	}
	paths, err := mandate.DefaultGrokPaths("")
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessGrok, capture.Config{Harness: capture.HarnessGrok, Grok: paths, Event: event})
}
