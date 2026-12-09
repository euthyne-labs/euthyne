package main

import (
	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

const harnessCopilot = "copilot"

const copilotConsent = `GitHub Copilot CLI: Euthyne also records what Copilot CLI does in the same repositories, the same way as above:
  - Copilot CLI hook events: session start and end, prompts, tool calls and failed tool calls,
    subagents and turn ends, with the same fields, hashes and git data
  - a salted digest of your Copilot user settings (~/.copilot/settings.json), not its contents
Copilot CLI reports no model, tokens or cost to hooks, so these receipts carry none.
Copilot CLI loads hooks when it starts, and repository hooks only in a folder you trusted.`

var copilotAgent = agentSpec{
	harness:    harnessCopilot,
	marker:     harnessCopilot,
	label:      "GitHub Copilot CLI",
	pre:        "preToolUse",
	events:     []string{"sessionStart", "userPromptSubmitted", "preToolUse", "postToolUse", "postToolUseFailure", "subagentStart", "subagentStop", "agentStop", "sessionEnd"},
	flat:       true,
	eventArg:   true,
	repoFile:   ".github/hooks/euthyne.json",
	backupName: "copilot-hooks",
	trustHint:  "restart copilot in the repository and trust the folder when it asks",
	consent:    copilotConsent,
	userFile: func() (string, error) {
		paths, err := mandate.DefaultCopilotPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserHooks(), nil
	},
}

func recordCopilotHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, event string) error {
	paths, err := mandate.DefaultCopilotPaths("")
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessCopilot, capture.Config{Harness: capture.HarnessCopilot, Copilot: paths, Event: event})
}
