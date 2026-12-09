package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

const harnessCursor = "cursor"

const cursorConsent = `Cursor: Euthyne also records what the Cursor agent does in the same repositories, in the editor
and in the cursor-agent CLI, the same way as above:
  - Cursor hook events: session start and end, prompts, tool calls (shell, file reads and edits,
    MCP) and their failures, subagent ends and turn ends, with the same fields, hashes and git data
  - the permission allow and deny lists of the cursor-agent CLI and your MCP server names,
    from cli-config.json, .cursor/cli.json and mcp.json
Cursor reports no tokens or cost to hooks, so Cursor receipts carry none.`

var cursorAgent = agentSpec{
	harness:    harnessCursor,
	marker:     harnessCursor,
	label:      "Cursor",
	events:     []string{"sessionStart", "beforeSubmitPrompt", "preToolUse", "postToolUse", "postToolUseFailure", "subagentStop", "stop", "sessionEnd"},
	pre:        "preToolUse",
	preArg:     true,
	flat:       true,
	repoFile:   ".cursor/hooks.json",
	backupName: "cursor-hooks",
	consent:    cursorConsent,
	userFile: func() (string, error) {
		paths, err := mandate.DefaultCursorPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserHooks(), nil
	},
	preview: cursorPreview,
}

func cursorPreview(root string) (string, error) {
	paths, err := mandate.DefaultCursorPaths(root)
	if err != nil {
		return "", err
	}
	c, err := paths.Capture()
	if err != nil {
		return "", err
	}
	servers := make([]string, 0, len(c.MCPServers))
	for _, s := range c.MCPServers {
		servers = append(servers, s.Name)
	}
	mcp := "none"
	if len(servers) > 0 {
		mcp = strings.Join(servers, ", ")
	}
	line := fmt.Sprintf("CLI %d allow · %d deny · MCP %s", len(c.Allow), len(c.Deny), mcp)
	if c.Incomplete {
		line += " · incomplete: a config file could not be read"
	}
	return line, nil
}

func recordCursorHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, event string) error {
	paths, err := mandate.DefaultCursorPaths("")
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessCursor, capture.Config{Harness: capture.HarnessCursor, Cursor: paths, Event: event, ProjectDir: os.Getenv("CURSOR_PROJECT_DIR")})
}
