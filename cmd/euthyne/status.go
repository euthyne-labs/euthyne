package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/spf13/cobra"
)

type statusJSON struct {
	Enrolled bool            `json:"enrolled"`
	Server   string          `json:"server,omitempty"`
	Org      string          `json:"org,omitempty"`
	Human    string          `json:"human,omitempty"`
	Device   string          `json:"device,omitempty"`
	Keystore string          `json:"keystore"`
	Consent  *config.Consent `json:"consent"`
	Repos    []string        `json:"repos"`

	HookSettings   string            `json:"hook_settings,omitempty"`
	Agents         []agentStatus     `json:"agents"`
	DuplicateHooks []duplicateHooks  `json:"duplicate_hooks,omitempty"`
	RemotePatterns []string          `json:"remote_patterns,omitempty"`
	Spool          spoolStatus       `json:"spool"`
	Sync           syncStatus        `json:"sync"`
	Hooks          hookErrors        `json:"hooks"`
	Telemetry      otelStatus        `json:"telemetry"`
	Policy         *policyStatusJSON `json:"policy,omitempty"`
}

type agentStatus struct {
	Name     string `json:"name"`
	Label    string `json:"label"`
	Hooks    string `json:"hooks"`
	Settings string `json:"settings,omitempty"`
	State    string `json:"state"`
	FirstAt  string `json:"first_receipt_at,omitempty"`
}

const (
	agentRecording    = "recording"
	agentWaiting      = "waiting_for_first_event"
	agentWaitingTrust = "waiting_for_trust"
)

type duplicateHooks struct {
	Name  string   `json:"name"`
	Label string   `json:"label"`
	User  string   `json:"user_settings"`
	Repos []string `json:"repo_settings"`
}

type spoolStatus struct {
	Pending  int `json:"pending"`
	Sent     int `json:"sent"`
	Rejected int `json:"rejected"`
}

type syncStatus struct {
	Running bool `json:"running"`
	syncState
}

type otelStatus struct {
	Enabled  bool   `json:"enabled"`
	Port     int    `json:"port,omitempty"`
	Running  bool   `json:"receiver_running"`
	Settings string `json:"settings,omitempty"`
}

func newStatusCmd(g *globals) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show this device's enrolment, spool, sync, hook errors and telemetry",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			st, err := collectStatus(home, g.keystore)
			if err != nil {
				return err
			}
			if asJSON {
				raw, err := json.Marshal(st)
				if err != nil {
					return fmt.Errorf("encode status: %w", err)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
				return err
			}
			printStatus(newUI(cmd.OutOrStdout()), st)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print one JSON object")
	return cmd
}

func collectStatus(home, keystore string) (statusJSON, error) {
	st := statusJSON{Keystore: keystore, Repos: []string{}, Agents: []agentStatus{}, Hooks: readHookErrors(home)}
	cfg, err := config.Load(home)
	switch {
	case errors.Is(err, config.ErrNotInitialized):
		return st, nil
	case err != nil:
		return st, err
	}
	st.Enrolled = cfg.Device != ""
	st.Server, st.Org, st.Human, st.Device, st.Consent = cfg.Server, cfg.Org, cfg.Human, cfg.Device, cfg.Consent
	for _, r := range cfg.Repos {
		st.Repos = append(st.Repos, r.Root)
	}
	st.RemotePatterns = cfg.RemotePatterns
	if cfg.UserHooks != nil {
		st.HookSettings = cfg.UserHooks.Settings
	}
	st.Agents = agentStatuses(home, cfg)
	st.DuplicateHooks = findDuplicateHooks(cfg)
	st.Policy = collectPolicyStatus(home, keystore, cfg)
	sp := spool.Spool{Home: home}
	for _, c := range []struct {
		list func() ([]spool.Entry, error)
		n    *int
	}{{sp.Pending, &st.Spool.Pending}, {sp.Sent, &st.Spool.Sent}, {sp.Rejected, &st.Spool.Rejected}} {
		entries, err := c.list()
		if err != nil {
			return st, err
		}
		*c.n = len(entries)
	}
	st.Sync = syncStatus{Running: held(filepath.Join(home, syncLockName)), syncState: readSyncState(home)}
	if cfg.OTel != nil {
		st.Telemetry = otelStatus{Enabled: true, Port: cfg.OTel.Port, Settings: cfg.OTel.Settings, Running: held(filepath.Join(home, otel.LockFile))}
	}
	return st, nil
}

func agentStatuses(home string, cfg config.Config) []agentStatus {
	out := []agentStatus{}
	for _, spec := range agents {
		a := agentStatus{Name: spec.harness, Label: spec.label, Hooks: hooksRepo}
		switch installed, ok := cfg.Agent(spec.harness); {
		case spec.harness == harnessClaudeCode:
			if cfg.UserHooks != nil {
				a.Hooks, a.Settings = hooksUser, cfg.UserHooks.Settings
			} else if !claudeInRepos(cfg) {
				if _, seen := firstReceipt(home, spec.harness); !seen {
					continue
				}
			}
		case !ok:
			continue
		case installed.UserHooks != nil:
			a.Hooks, a.Settings = hooksUser, installed.UserHooks.Settings
		}
		a.State = agentWaiting
		if spec.trustHint != "" && !(a.Hooks == hooksUser && spec.repoTrust) {
			a.State = agentWaitingTrust
		}
		if at, ok := firstReceipt(home, spec.harness); ok {
			a.State, a.FirstAt = agentRecording, at.UTC().Format(time.RFC3339)
		}
		out = append(out, a)
	}
	return out
}

func findDuplicateHooks(cfg config.Config) []duplicateHooks {
	var out []duplicateHooks
	for _, spec := range agents {
		if _, ok := cfg.Agent(spec.harness); spec.userOnly() || !ok && spec.harness != harnessClaudeCode {
			continue
		}
		user, err := spec.target("", true)
		if err != nil || !spec.hooksIn(user) {
			continue
		}
		d := duplicateHooks{Name: spec.harness, Label: spec.label, User: user}
		for _, r := range cfg.Repos {
			if path := spec.repoSettings(r.Root); spec.hooksIn(path) {
				d.Repos = append(d.Repos, path)
			}
		}
		if len(d.Repos) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func claudeInRepos(cfg config.Config) bool {
	for _, r := range cfg.Repos {
		settings, err := readObject(claudeAgent.repoSettings(r.Root))
		if err != nil {
			continue
		}
		raw, ok := settings.get("hooks")
		if !ok {
			continue
		}
		hooks, err := parseObject(raw)
		if err != nil {
			continue
		}
		for _, m := range hooks {
			if groups, err := arrayValues(m.value); err == nil && hasEuthyneHook(groups) {
				return true
			}
		}
	}
	return false
}

func held(lock string) bool {
	unlock, free, err := fsutil.TryLock(lock)
	if err != nil {
		return false
	}
	if free {
		_ = unlock()
	}
	return !free
}

func printStatus(u ui, st statusJSON) {
	if !st.Enrolled {
		u.warn("Not enrolled: run euthyne init in a repository")
		return
	}
	u.ok("Device %s in org %s %s", u.proof(st.Device), st.Org, u.muted("("+st.Server+", user "+orDash(st.Human)+", keys in "+st.Keystore+")"))
	if st.Consent != nil {
		u.ok("Recording accepted %s", u.muted("(terms "+st.Consent.Version+", "+st.Consent.AcceptedAt+")"))
	} else {
		u.warn("Recording not accepted on this device: run euthyne init")
	}
	u.ok("%d enrolled %s", len(st.Repos), plural(len(st.Repos), "repository", "repositories"))
	if len(st.RemotePatterns) > 0 {
		u.ok("Also recording repositories whose origin remote matches %s", strings.Join(st.RemotePatterns, ", "))
	}
	if st.HookSettings != "" {
		u.ok("Hooks in %s %s", st.HookSettings, u.muted("(every project)"))
	}
	for _, a := range st.Agents {
		where := "hooks in each enrolled repository"
		if a.Settings != "" {
			where = "hooks in " + a.Settings
		}
		switch a.State {
		case agentRecording:
			u.ok("%s: recording %s", a.Label, u.muted("("+where+", first receipt "+a.FirstAt+")"))
		case agentWaitingTrust:
			spec, _ := agentNamed(a.Name)
			u.warn("%s: waiting for trust, %s %s", a.Label, spec.trustHint, u.muted("("+where+")"))
		default:
			u.ok("%s: waiting for its first event %s", a.Label, u.muted("("+where+")"))
		}
	}
	for _, d := range st.DuplicateHooks {
		fix := "euthyne init --hooks user"
		if d.Name != harnessClaudeCode {
			fix = "euthyne init --agent " + d.Name + " --hooks user"
		}
		u.warn("%s hooks run from %s and from %s, so every action is recorded twice: run %s to keep only the user ones", d.Label, d.User, strings.Join(d.Repos, ", "), fix)
	}
	spoolLine := fmt.Sprintf("Spool: %d pending, %d sent, %d rejected", st.Spool.Pending, st.Spool.Sent, st.Spool.Rejected)
	if st.Spool.Rejected > 0 {
		u.warn("%s", spoolLine)
	} else {
		u.ok("%s", spoolLine)
	}
	switch {
	case st.Sync.Running:
		u.ok("Sync running")
	case st.Sync.LastError != "":
		u.warn("Last sync failed at %s: %s", st.Sync.LastAttemptAt, st.Sync.LastError)
	case st.Sync.LastSuccessAt != "":
		u.ok("Last sync %s", st.Sync.LastSuccessAt)
	default:
		u.warn("Never synced")
	}
	printPolicyStatus(u, st.Policy)
	if st.Hooks.Errors > 0 {
		u.warn("%d hook %s, last at %s: %s %s", st.Hooks.Errors, plural(st.Hooks.Errors, "error", "errors"), st.Hooks.LastErrorAt, st.Hooks.LastError, u.muted("(hook.log)"))
	} else {
		u.ok("No hook errors")
	}
	if st.Hooks.Malformed > 0 {
		u.warn("%d malformed hook %s signed as reduced receipts", st.Hooks.Malformed, plural(st.Hooks.Malformed, "payload", "payloads"))
	}
	if st.Telemetry.Enabled {
		state := "receiver idle"
		if st.Telemetry.Running {
			state = "receiver running"
		}
		u.ok("Telemetry on, %s on %s", state, otel.Addr(st.Telemetry.Port))
	} else {
		u.warn("Telemetry off: tokens and cost are not recorded")
	}
}
