package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/euthyne-labs/euthyne/internal/policy"
	"github.com/spf13/cobra"
)

const (
	harnessClaudeCode = "claude-code"
	harnessClaude     = "claude"
	hookLogName       = "hook.log"
	hookErrorsName    = "hook-errors.json"
	syncLockName      = "sync.lock"
	syncFailedName    = "sync.failed"
	syncBackoff       = time.Minute
	seenDir           = "seen"
	maxHookLog        = 1 << 20
)

var spawnReceiver = func(home string, port int) error {
	return detach("otel", "--home", home, "--port", strconv.Itoa(port))
}

var spawnSync = func(home, keystore string) error {
	return detach("sync", "--detach", "--home", home, "--keystore", keystore)
}

func detach(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate euthyne binary: %w", err)
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start euthyne %s: %w", args[0], err)
	}
	return cmd.Process.Release()
}

type hookErrors struct {
	Errors      int    `json:"errors"`
	LastError   string `json:"last_error,omitempty"`
	LastErrorAt string `json:"last_error_at,omitempty"`
	Malformed   int    `json:"malformed"`
	MalformedAt string `json:"last_malformed_at,omitempty"`
}

func newHookCmd(g *globals) *cobra.Command {
	return &cobra.Command{
		Use:   "hook <harness> [event]",
		Short: "Sign a receipt for one agent hook event read from stdin",
		Long:  "Called by the agent harness on every hook event, as euthyne hook claude-code, euthyne hook codex, euthyne hook cursor, euthyne hook grok-build, euthyne hook copilot <event>, euthyne hook opencode (from the plugin euthyne init writes for OpenCode), euthyne hook devin-desktop, euthyne hook gemini-cli, euthyne hook antigravity <event> or euthyne hook hermes. Reads the event JSON on stdin, checks it against the session mandate, signs an action receipt with the session key, appends it to the local spool and starts a background sync. Never touches the network itself and always exits 0: errors go to hook.log and show in euthyne status. Cursor, Gemini CLI, Grok Build and Hermes install their pre-tool hook with the event name after the harness (euthyne hook gemini-cli BeforeTool), so a payload that hook cannot read fails closed. It writes to stdout only on a pre-tool event (PreToolUse, preToolUse, BeforeTool or pre_tool_call) that the org policy, cached on this machine and enforced, denies or asks about: the harness's deny contract, naming the rule id and its reason, never the policy text. Only Claude Code can ask; elsewhere an ask rule denies. Without an enrolled device or accepted consent it records nothing.",
		Example: `  # .claude/settings.local.json, for PostToolUse and the other events
  {"type": "command", "command": "euthyne hook claude-code"}

  # .codex/hooks.json, written by euthyne init --agent codex
  {"type": "command", "command": "euthyne hook codex"}

  # .cursor/hooks.json, written by euthyne init --agent cursor
  {"type": "command", "command": "euthyne hook cursor"}

  # .github/hooks/euthyne.json, written by euthyne init --agent copilot
  {"type": "command", "command": "euthyne hook copilot postToolUse"}

  # .opencode/plugins/euthyne.js, written by euthyne init --agent opencode, pipes each event to
  euthyne hook opencode

  # .devin/hooks.json, written by euthyne init --agent devin-desktop
  {"command": "/usr/local/bin/euthyne hook devin-desktop", "show_output": false}

  # .gemini/settings.json, written by euthyne init --agent gemini-cli
  {"type": "command", "command": "euthyne hook gemini-cli"}
  {"type": "command", "command": "euthyne hook gemini-cli BeforeTool"}

  # .agents/hooks.json, written by euthyne init --agent antigravity
  {"euthyne": {"Stop": [{"type": "command", "command": "euthyne hook antigravity Stop"}]}}`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := g.stateDir()
			if err != nil {
				return nil
			}
			run := &hookState{}
			defer func() {
				if r := recover(); r != nil {
					noteHookError(home, fmt.Errorf("hook panicked: %v", r))
					run.failClosed(cmd, g, home, args)
				}
			}()
			if err := runHook(cmd, withHookRun(g, run), home, args); err != nil {
				noteHookError(home, err)
				run.failClosed(cmd, g, home, args)
			}
			return nil
		},
	}
}

func runHook(cmd *cobra.Command, g *globals, home string, args []string) error {
	if err := checkHookArgs(args); err != nil {
		return err
	}
	harness := args[0]
	if harness == harnessClaude {
		harness = harnessClaudeCode
	}
	trusted, err := config.Load(home)
	if errors.Is(err, config.ErrNotInitialized) {
		return nil
	}
	if err != nil {
		return err
	}
	if !trusted.Consented() {
		return nil
	}
	if harness != harnessClaudeCode && !trusted.AgentAccepted(harness) {
		return nil
	}
	event := ""
	if len(args) > 1 {
		event = args[1]
	}
	switch harness {
	case harnessCodex:
		return recordCodexHook(cmd, g, home, trusted)
	case harnessCursor:
		return recordCursorHook(cmd, g, home, trusted, event)
	case harnessGemini:
		return recordGeminiHook(cmd, g, home, trusted, event)
	case harnessAntigravity:
		return recordAntigravityHook(cmd, g, home, trusted, args[1])
	case harnessHermes:
		return recordHermesHook(cmd, g, home, trusted, event)
	case harnessGrok:
		return recordGrokHook(cmd, g, home, trusted, event)
	case harnessCopilot:
		return recordCopilotHook(cmd, g, home, trusted, event)
	case harnessOpenCode:
		return recordOpenCodeHook(cmd, g, home, trusted)
	case harnessDevin:
		return recordDevinHook(cmd, g, home, trusted)
	}
	if trusted.OTel != nil {
		port := trusted.OTel.Port
		if _, err := otel.EnsureRunning(home, time.Now(), func() error { return spawnReceiver(home, port) }); err != nil {
			noteHookError(home, fmt.Errorf("start the telemetry receiver: %w", err))
		}
	}
	store, err := g.keyStore()
	if err != nil {
		return err
	}
	paths, err := mandate.DefaultPaths("")
	if err != nil {
		return err
	}
	raw, err := g.run.read(cmd)
	if err != nil {
		return fmt.Errorf("read hook payload: %w", err)
	}
	project := os.Getenv("CLAUDE_PROJECT_DIR")
	if project == "" {
		project, _ = os.Getwd()
	}
	rec, err := capture.Record(cmd.Context(), capture.Config{
		Home:             home,
		Keys:             store,
		Trusted:          trusted,
		Claude:           paths,
		ProjectDir:       os.Getenv("CLAUDE_PROJECT_DIR"),
		Protect:          hookProtection(home),
		HookMissing:      preToolHookMissing(claudeAgent, trusted, project),
		OwnerHookMissing: ownerHookMissing(trusted, project),
		Now:              time.Now,
		Random:           rand.Reader,
	}, raw)
	emitDecision(cmd, g, harnessClaudeCode, "", home, trusted, raw, rec, err)
	if errors.Is(err, capture.ErrFromGrok) || errors.Is(err, capture.ErrFromCursor) || errors.Is(err, capture.ErrFromCopilot) {
		appendHookLog(home, "skipped: "+err.Error())
		return nil
	}
	if errors.Is(err, capture.ErrNoConsent) || errors.Is(err, capture.ErrNotEnrolled) || errors.Is(err, capture.ErrNoPolicy) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Malformed != "" {
		noteMalformed(home, rec)
	}
	markSeen(home, harnessClaudeCode)
	return afterRecord(home, g, trusted)
}

func recordAgentHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, harness string, cfg capture.Config) error {
	store, err := g.keyStore()
	if err != nil {
		return err
	}
	raw, err := g.run.read(cmd)
	if err != nil {
		return fmt.Errorf("read hook payload: %w", err)
	}
	wd, _ := os.Getwd()
	cfg.Home, cfg.Keys, cfg.Trusted, cfg.HookDir, cfg.Now, cfg.Random = home, store, trusted, wd, time.Now, rand.Reader
	cfg.Protect = hookProtection(home)
	spec, _ := agentNamed(harness)
	if spec.enforces() {
		cfg.HookMissing = preToolHookMissing(spec, trusted, wd)
	}
	cfg.OwnerHookMissing = ownerHookMissing(trusted, wd)
	rec, err := capture.Record(cmd.Context(), cfg, raw)
	emitDecision(cmd, g, harness, cfg.Event, home, trusted, raw, rec, err)
	if errors.Is(err, capture.ErrCursorFromGrok) {
		appendHookLog(home, "skipped: "+err.Error())
		return nil
	}
	if errors.Is(err, capture.ErrNoConsent) || errors.Is(err, capture.ErrNotEnrolled) || errors.Is(err, capture.ErrNoPolicy) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Malformed != "" {
		noteMalformed(home, rec)
	}
	markSeen(home, harness)
	return afterRecord(home, g, trusted)
}

func ownerHookMissing(trusted config.Config, dir string) func(string) bool {
	return func(owner string) bool {
		spec, err := agentNamed(owner)
		return err != nil || !spec.enforces() || preToolHookMissing(spec, trusted, dir)
	}
}

type preToolOutput struct {
	HookSpecificOutput preToolDecision `json:"hookSpecificOutput"`
}

type preToolDecision struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

type cursorDecision struct {
	Permission   string `json:"permission"`
	UserMessage  string `json:"user_message"`
	AgentMessage string `json:"agent_message"`
}

type copilotDecision struct {
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

type reasonDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type denyContract struct {
	ask    bool
	encode func(verdict, reason string) any
}

var denyContracts = map[string]denyContract{
	harnessClaudeCode: {ask: true, encode: func(v, r string) any {
		return preToolOutput{preToolDecision{HookEventName: "PreToolUse", PermissionDecision: v, PermissionDecisionReason: r}}
	}},
	harnessCodex: {encode: func(v, r string) any {
		return preToolOutput{preToolDecision{HookEventName: "PreToolUse", PermissionDecision: v, PermissionDecisionReason: r}}
	}},
	harnessCursor:  {encode: func(v, r string) any { return cursorDecision{Permission: v, UserMessage: r, AgentMessage: r} }},
	harnessCopilot: {encode: func(v, r string) any { return copilotDecision{PermissionDecision: v, PermissionDecisionReason: r} }},
	harnessGemini:  {encode: func(v, r string) any { return reasonDecision{Decision: v, Reason: r} }},
	harnessGrok:    {encode: func(v, r string) any { return reasonDecision{Decision: v, Reason: r} }},
	harnessHermes:  {encode: func(v, r string) any { return reasonDecision{Decision: "block", Reason: r} }},
}

func preInvocation(harness, event string, raw []byte) bool {
	spec, err := agentNamed(harness)
	if err != nil || !spec.enforces() {
		return false
	}
	if event != "" {
		return event == spec.pre
	}
	if capture.PreEvent(harness, raw) {
		return true
	}
	return !spec.preArg && !spec.eventArg && !json.Valid(raw)
}

func emitDecision(cmd *cobra.Command, g *globals, harness, event, home string, trusted config.Config, raw []byte, rec capture.Recorded, err error) {
	contract, ok := denyContracts[harness]
	if !ok {
		return
	}
	d := rec.Decision
	if d == nil && (err != nil || rec.Malformed != "") && preInvocation(harness, event, raw) && !skipped(err) {
		cause := policy.CauseError
		if err == nil {
			cause = policy.CauseMalformed
		}
		ks, _ := g.keyStore()
		if fallback, ok := capture.PolicyFallback(home, trusted.Org, ks, cause, time.Now()); ok {
			d = &fallback
		}
	} else if !rec.Pre {
		return
	}
	if d == nil || !d.Blocks() {
		return
	}
	verdict, reason := d.Effect, d.Message()
	if verdict == policy.EffectAsk && !contract.ask {
		spec, _ := agentNamed(harness)
		verdict, reason = policy.EffectDeny, reason+" ("+spec.label+" hooks cannot ask, so this is denied)"
	}
	out, merr := json.Marshal(contract.encode(verdict, reason))
	if merr != nil {
		return
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(out))
	if g.run != nil {
		g.run.decided = true
	}
	appendHookLog(home, fmt.Sprintf("%s: org policy answered %s, rule %s", harness, verdict, d.Rule))
}

type hookState struct {
	raw      []byte
	consumed bool
	decided  bool
}

func withHookRun(g *globals, run *hookState) *globals {
	next := *g
	next.run = run
	return &next
}

func (r *hookState) read(cmd *cobra.Command) ([]byte, error) {
	if r == nil {
		return io.ReadAll(io.LimitReader(cmd.InOrStdin(), capture.MaxPayloadBytes+1))
	}
	if !r.consumed {
		r.raw, _ = io.ReadAll(io.LimitReader(cmd.InOrStdin(), capture.MaxPayloadBytes+1))
		r.consumed = true
	}
	return r.raw, nil
}

func (r *hookState) failClosed(cmd *cobra.Command, g *globals, home string, args []string) {
	if r.decided || len(args) == 0 {
		return
	}
	harness, event := args[0], ""
	if harness == harnessClaude {
		harness = harnessClaudeCode
	}
	if len(args) > 1 {
		event = args[1]
	}
	raw, _ := r.read(cmd)
	if !preInvocation(harness, event, raw) {
		return
	}
	ks, _ := g.keyStore()
	var d policy.Decision
	if trusted, err := config.Load(home); err == nil {
		fallback, ok := capture.PolicyFallback(home, trusted.Org, ks, policy.CauseError, time.Now())
		if !ok {
			return
		}
		d = fallback
	} else if ks != nil && policy.AnyPin(ks) {
		d = policy.Unavailable(nil, policy.CauseError)
	} else {
		return
	}
	emitDecision(cmd, withHookRun(g, r), harness, event, home, config.Config{}, raw, capture.Recorded{Pre: true, Decision: &d}, nil)
}

func skipped(err error) bool {
	return errors.Is(err, capture.ErrNoConsent) || errors.Is(err, capture.ErrNotEnrolled) || errors.Is(err, capture.ErrNoPolicy) ||
		errors.Is(err, capture.ErrFromCursor) || errors.Is(err, capture.ErrFromCopilot) || errors.Is(err, capture.ErrFromGrok) ||
		errors.Is(err, capture.ErrCursorFromGrok)
}

func checkHookArgs(args []string) error {
	var names, withEvent []string
	for _, a := range agents {
		names = append(names, a.harness)
		if a.eventArg {
			withEvent = append(withEvent, a.harness)
		}
		if len(args) > 0 && (args[0] == a.harness || a.harness == harnessClaudeCode && args[0] == harnessClaude) {
			if a.eventArg && len(args) == 2 || !a.eventArg && len(args) == 1 || a.preArg && len(args) == 2 && args[1] == a.pre {
				return nil
			}
		}
	}
	return fmt.Errorf("hook needs one harness, %s, and the event name after %s", strings.Join(names, ", "), strings.Join(withEvent, " or "))
}

func afterRecord(home string, g *globals, trusted config.Config) error {
	if trusted.Device != "" {
		if err := startSync(home, g.keystore, time.Now()); err != nil {
			noteHookError(home, err)
		}
	}
	return nil
}

func seenPath(home, harness string) string {
	return filepath.Join(home, seenDir, harness)
}

func markSeen(home, harness string) {
	path := seenPath(home, harness)
	if _, err := os.Stat(path); err == nil {
		return
	}
	if err := fsutil.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return
	}
	_ = fsutil.WriteFileAtomic(path, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

func firstReceipt(home, harness string) (time.Time, bool) {
	info, err := os.Stat(seenPath(home, harness))
	if err != nil {
		return time.Time{}, false
	}
	return info.ModTime(), true
}

func startSync(home, keystore string, now time.Time) error {
	unlock, free, err := fsutil.TryLock(filepath.Join(home, syncLockName))
	if err != nil || !free {
		return err
	}
	if err := unlock(); err != nil {
		return err
	}
	info, err := os.Stat(filepath.Join(home, syncFailedName))
	switch {
	case err == nil && now.Sub(info.ModTime()) < syncBackoff:
		return nil
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return spawnSync(home, keystore)
}

func appendHookLog(home, line string) {
	path := filepath.Join(home, hookLogName)
	flags := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if info, err := os.Stat(path); err == nil && info.Size() > maxHookLog {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().UTC().Format(time.RFC3339), line)
}

func updateHookErrors(home string, change func(*hookErrors)) {
	path := filepath.Join(home, hookErrorsName)
	unlock, locked, err := fsutil.TryLock(path + ".lock")
	if err != nil || !locked {
		return
	}
	defer func() { _ = unlock() }()
	var h hookErrors
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &h)
	}
	change(&h)
	if raw, err := json.Marshal(h); err == nil {
		_ = fsutil.WriteFileAtomic(path, raw, 0o600)
	}
}

func noteHookError(home string, err error) {
	appendHookLog(home, "error: "+err.Error())
	updateHookErrors(home, func(h *hookErrors) {
		h.Errors++
		h.LastError, h.LastErrorAt = err.Error(), time.Now().UTC().Format(time.RFC3339)
	})
}

func noteMalformed(home string, rec capture.Recorded) {
	appendHookLog(home, fmt.Sprintf("malformed payload signed as reduced receipt %s in session %s: %s", rec.ID, rec.Session, rec.Malformed))
	updateHookErrors(home, func(h *hookErrors) {
		h.Malformed++
		h.MalformedAt = time.Now().UTC().Format(time.RFC3339)
	})
}

func readHookErrors(home string) hookErrors {
	var h hookErrors
	if raw, err := os.ReadFile(filepath.Join(home, hookErrorsName)); err == nil {
		_ = json.Unmarshal(raw, &h)
	}
	return h
}
