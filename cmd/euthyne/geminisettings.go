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

const harnessGemini = "gemini-cli"

const geminiConsent = `Gemini CLI: Euthyne also records what Gemini CLI does in the same repositories, the same way as above:
  - Gemini CLI hook events: session start and end, prompts, tool calls (shell commands, file
    writes and edits, reads, web, MCP) and turn ends, with the same fields, hashes and git data
  - your Gemini CLI tool rules (tools.allowed, tools.exclude, tools.confirmationRequired) and MCP
    server names, from the settings.json files Gemini CLI reads
  - tokens, read from the Gemini CLI session file each hook names (Gemini CLI reports no cost)`

var geminiAgent = agentSpec{
	harness:    harnessGemini,
	marker:     harnessGemini,
	label:      "Gemini CLI",
	events:     []string{"SessionStart", "BeforeAgent", "BeforeTool", "AfterTool", "AfterAgent", "SessionEnd"},
	toolEvents: map[string]bool{"BeforeTool": true, "AfterTool": true},
	pre:        "BeforeTool",
	preArg:     true,
	repoFile:   ".gemini/settings.json",
	backupName: "gemini-settings",
	consent:    geminiConsent,
	userFile: func() (string, error) {
		paths, err := mandate.DefaultGeminiPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserSettings(), nil
	},
	preview: geminiPreview,
}

func geminiPreview(root string) (string, error) {
	paths, err := mandate.DefaultGeminiPaths(root)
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
	line := fmt.Sprintf("%d allowed · %d confirm · %d excluded · MCP %s", len(c.Allow), len(c.Ask), len(c.Deny), mcp)
	if c.Incomplete {
		line += " · incomplete: a settings file could not be read or the folder is not trusted yet, checks will read unknown"
	}
	return line, nil
}

func recordGeminiHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, event string) error {
	paths, err := mandate.DefaultGeminiPaths("")
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessGemini, capture.Config{Harness: capture.HarnessGemini, Gemini: paths, Event: event, ProjectDir: os.Getenv("GEMINI_PROJECT_DIR")})
}
