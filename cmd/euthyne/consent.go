package main

import (
	"bufio"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/config"
)

const consentText = `Euthyne records what Claude Code does in the repositories you enrol, so you can prove it later.

Recorded on this machine, signed, and sent to %s:
  - harness, model, your Euthyne user ID, repo remote, branch, commits, timestamps
  - each tool call: tool name, MCP server and tool names, outcome, duration, file paths, git blob SHAs
  - web research: the domain in clear; full URLs and search queries only as salted hashes
  - the permission mode, your Claude Code permission rules (allow, ask, deny), MCP server names and
    sandbox settings, and whether each action was inside them
  - tokens, cost and API time, from Claude Code's telemetry

Never sent, kept on this machine only as salted hashes or not at all:
  - prompts, tool inputs and outputs, file contents, diffs, transcripts
  - settings env blocks, API keys and key helpers, MCP server commands, URLs, headers and env
  - every telemetry attribute other than tokens, cost, duration, model and session ids

To read tokens and cost, init then asks to add Claude Code telemetry lines to your user settings
(%s), exported only to an authenticated receiver on 127.0.0.1. Skip it with --no-otel.

Consent text version ` + config.ConsentVersion + `.`

func readAcceptance(in *bufio.Reader) bool {
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "yes" || answer == "y"
}
