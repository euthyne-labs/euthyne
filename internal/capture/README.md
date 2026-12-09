# Capture adapters

One adapter per agent turns that agent's hook payloads into signed receipts. `Harnesses()` lists the registered adapters, `cmd/euthyne/agents.go` lists the agents `euthyne init` can install, and both must name the same agents.

## Adding an agent

1. Write the adapter in `internal/capture/<agent>.go` and register it in `adapters` (`event.go`). Put real payloads, one file per documented event, in `internal/capture/testdata/<agent>/NN-<event>.json`. Use `${REPO}` where the payload names the project and `${CODEX_HOME}`, `${CURSOR_DIR}`, `${GEMINI_DIR}`, `${GROK_HOME}`, `${COPILOT_HOME}` or `${CLAUDE_DIR}` for paths under the agent's home. Number the files in the order the agent fires them.
2. Add the `agentSpec` in `cmd/euthyne/<agent>settings.go` and append it to `agents`.
3. Add `cmd/euthyne/testdata/conformance/<harness>/agent.json` and a `foreign.json` (or `foreign.yaml`): a settings file holding somebody else's hook, written the way the agent's installer writes it, with `foreign-hook` somewhere in its command. Agents whose hook is a file of their own, like the OpenCode plugin, list sibling files that must survive in `siblings` instead.

`agent.json` is the only per-agent test code:

| Field | Meaning |
|---|---|
| `fixtures` | Fixture directory, relative to `cmd/euthyne` |
| `event_args` | Fixture file to the event name, for agents whose hook takes it as an argument |
| `expect` | Per fixture: `no_receipt` plus a `why` for payload-keyed skips, `stdout` for the exact output the agent contract needs, `decision` for the decision a pre-tool hook must return |
| `foreign`, `siblings` | The settings file and extra files that install and uninstall must leave byte-identical |
| `claude_skip` | A fixture that the Claude Code hook must skip once this agent is accepted, and the `hook.log` line it leaves |
| `trust` or `no_trust` | A project settings file, the marker string in it and the user-level file that trusts the project, or the reason the agent has no trust gate |

The conformance suite then checks the agent without any new test code: install and uninstall in both scopes, idempotency, a tracked hooks file being refused, absolute and quoted hook commands, every fixture becoming a receipt, the per-session chain offline and on the server, gating by acceptance and by enrolled repository, the Claude Code skip, project trust, malformed payloads becoming reduced receipts, and the hook never writing to stdout or stderr unless `expect` says so.

Agents that enforce an org policy set `pre` on their `agentSpec` (and `preArg` when the pre-tool hook carries the event name), map their native tools onto the rule vocabulary (`Bash`, `Read`, `Write`, `Edit`, `WebFetch`, `mcp__server__tool`) in the adapter's `policy` checks, and add a `policy` block to `agent.json`: the pre-tool fixture, how the shell and edit tools are named in the payload, the subagent and session fields, a post-tool fixture for the gap check and `golden`, the exact deny the hook prints. `decisionOf` in `cmd/euthyne/conformance_test.go` reads each agent's stdout contract, and `denyContracts` in `hook.go` writes it. Run with `UPDATE_GOLDEN=1` to rewrite the goldens. A record-only agent's hook that prints anything fails the suite.

## Running the suites

```sh
go test ./cmd/euthyne -run 'TestAdapterConformance|TestConformance'
go test ./cmd/euthyne -run 'TestAdapterConformance/codex'
```

The live harness runs the installed agents headless in a temp project with a temp `HOME`, against a local mock model, and prints a matrix of agent, version, result, events seen and chain result:

```sh
go/scripts/live-agents.sh
EUTHYNE_LIVE_ONLY=codex,gemini-cli go/scripts/live-agents.sh
EUTHYNE_CODEX_BIN=/path/to/codex go/scripts/live-agents.sh
```

Binaries come from `EUTHYNE_<AGENT>_BIN`, then `PATH`, then the agent's usual install location. Claude Code, Codex, Gemini CLI and OpenCode take a custom model endpoint, so they run against the mocks in `cmd/euthyne/livemock_test.go`, `codexlive_test.go`, `geminilive_test.go` and `opencodelive_test.go` without any credentials. Cursor, Grok Build, Antigravity and Copilot CLI have no custom endpoint and need a real sign-in, which the harness never provides: they show as skipped with the reason. `TestGrokLiveSession` and `TestAntigravityLiveSession` run them for real when `EUTHYNE_GROK_BIN` or `EUTHYNE_AGY_BIN` is set. Devin Desktop is a GUI app and Hermes has no mock recipe yet.

To add a mock-capable agent to the matrix, add an entry to `liveAgents` in `cmd/euthyne/live_test.go` with a `prepare` function that writes its config and returns its headless command line.

CI runs the conformance suite in the `go` job and the mock-model harness in the `live-agents` job, with the agent versions pinned in `.github/workflows/ci.yml`.
