package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

const harnessOpenCode = "opencode"

const openCodeConsent = `OpenCode: Euthyne also records what OpenCode does in the same repositories, the same way as above:
  - OpenCode plugin events: session start and deletion, prompts, tool calls (bash, edit, write,
    patches, MCP and the others), permission requests and replies, turn ends and errors, with the
    same fields, hashes and git data
  - the permission rules and MCP server names in your opencode.json files
  - tokens and cost, as OpenCode reports them for the session
OpenCode loads the Euthyne plugin when it starts: restart any OpenCode already running.`

const openCodePluginMarker = "// Written by euthyne init and removed by euthyne uninstall, which find this file by this exact first line."

const openCodePluginBody = `import { spawn } from "node:child_process";

const command = %s;

export const EuthyneCapture = async ({ directory }) => {
  const sessions = new Map();
  const asked = new Map();
  const track = (id) => sessions.get(id) ?? sessions.set(id, { messages: new Map() }).get(id);
  const send = (event, sessionID, fields) =>
    new Promise((resolve) => {
      if (!sessionID) return resolve();
      try {
        const child = spawn(command, { cwd: directory, shell: true, stdio: ["pipe", "ignore", "ignore"] });
        const timer = setTimeout(() => child.kill(), 10000);
        const done = () => {
          clearTimeout(timer);
          resolve();
        };
        child.on("error", done);
        child.on("close", done);
        child.stdin.on("error", () => {});
        child.stdin.end(JSON.stringify({ hook_event_name: event, session_id: sessionID, cwd: directory, ...fields }));
      } catch {
        resolve();
      }
    });
  return {
    "chat.message": (input, output) => send("ChatMessage", input.sessionID, { input, output }),
    "tool.execute.after": (input, output) => send("ToolExecuteAfter", input.sessionID, { input, output }),
    event: async ({ event }) => {
      const p = event.properties ?? {};
      const id = p.sessionID ?? p.info?.id;
      switch (event.type) {
        case "session.updated":
          if (id) track(id).session = { tokens: p.info?.tokens, cost: p.info?.cost, model: p.info?.model?.id };
          return;
        case "message.updated":
          if (id && p.info?.role === "assistant" && p.info.time?.completed)
            track(id).messages.set(p.info.id, { tokens: p.info.tokens, cost: p.info.cost, model: p.info.modelID });
          return;
        case "session.created":
          return send("SessionCreated", id, { event: p });
        case "permission.asked":
          asked.set(p.id, p);
          return send("PermissionAsked", id, { event: p });
        case "permission.replied": {
          const request = asked.get(p.requestID);
          asked.delete(p.requestID);
          return send("PermissionReplied", id, { event: p, asked: request });
        }
        case "session.idle": {
          const s = sessions.get(id);
          return send("SessionIdle", id, { event: p, usage: s && { session: s.session, messages: [...s.messages.values()] } });
        }
        case "session.error":
          return send("SessionError", id, { event: p });
        case "session.deleted":
          sessions.delete(id);
          return send("SessionDeleted", id, { event: p });
      }
    },
  };
};
`

var openCodeAgent = agentSpec{
	harness:  harnessOpenCode,
	marker:   harnessOpenCode,
	label:    "OpenCode",
	repoFile: ".opencode/plugins/euthyne.js",
	consent:  openCodeConsent,
	plugin:   true,
	userFile: func() (string, error) {
		paths, err := mandate.DefaultOpenCodePaths("")
		if err != nil {
			return "", err
		}
		return paths.UserPlugin(), nil
	},
}

func openCodePlugin(command string) ([]byte, error) {
	quoted, err := json.Marshal(command)
	if err != nil {
		return nil, fmt.Errorf("encode plugin command: %w", err)
	}
	return []byte(openCodePluginMarker + "\n" + fmt.Sprintf(openCodePluginBody, quoted)), nil
}

func ownPlugin(path string) (bool, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("read %s: %w", path, err)
	}
	first, _, _ := bytes.Cut(raw, []byte("\n"))
	return true, string(first) == openCodePluginMarker, nil
}

func (a agentSpec) checkPlugin(path string) error {
	exists, ours, err := ownPlugin(path)
	if err != nil {
		return err
	}
	if exists && !ours {
		return fmt.Errorf("%s exists and was not written by euthyne, move it first", path)
	}
	return nil
}

func (a agentSpec) installPlugin(path, command string) (bool, error) {
	if err := a.checkPlugin(path); err != nil {
		return false, err
	}
	want, err := openCodePlugin(command)
	if err != nil {
		return false, err
	}
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, want) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	return true, fsutil.WriteFileAtomic(path, want, 0o644)
}

func (a agentSpec) removePlugin(path string) (bool, error) {
	exists, ours, err := ownPlugin(path)
	if err != nil || !exists || !ours {
		return false, err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("remove %s: %w", path, err)
	}
	return true, nil
}

func recordOpenCodeHook(cmd *cobra.Command, g *globals, home string, trusted config.Config) error {
	paths, err := mandate.DefaultOpenCodePaths("")
	if err != nil {
		return err
	}
	return recordAgentHook(cmd, g, home, trusted, harnessOpenCode, capture.Config{Harness: capture.HarnessOpenCode, OpenCode: paths})
}
