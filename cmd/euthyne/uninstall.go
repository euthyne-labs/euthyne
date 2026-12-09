package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/apiclient"
	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/spf13/cobra"
)

func newUninstallCmd(g *globals) *cobra.Command {
	var yes, all bool
	var unenrol, agentNames []string
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Remove exactly what init wrote: the hooks in this repository and, with the last repository, the user-level hooks and telemetry lines",
		Long:  "Removes the Claude Code hooks init added to .claude/settings.local.json and its .git/info/exclude line, the Codex hooks in .codex/hooks.json, the Cursor hooks in .cursor/hooks.json, the Copilot CLI hooks in .github/hooks/euthyne.json, the OpenCode plugin in .opencode/plugins/euthyne.js, the Devin Desktop hooks in .devin/hooks.json, the Gemini CLI hooks in .gemini/settings.json and the Antigravity hooks in .agents/hooks.json when those agents were installed, and stops recording this repository, unless an --enrol pattern still matches it. --enrol <pattern> removes that pattern instead and leaves the enrolled repositories alone. When no enrolled repository or pattern is left, or with --all, also removes the hooks and telemetry lines init added to your user settings and deletes the backups init made of that file. --all also forgets every pattern. --agent codex, cursor, grok-build, copilot, opencode, devin-desktop, gemini-cli, antigravity or hermes removes only that agent's hooks, from every enrolled repository and your user settings, and stops recording it. --all also withdraws your recording consent on the server, which revokes this device and its token, and replaces the device key so a later euthyne init enrols afresh; nothing is removed if the server cannot be reached. Receipts already signed stay valid.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			cfg, err := config.Load(home)
			if err != nil {
				return err
			}
			if len(agentNames) > 0 {
				if all || len(unenrol) > 0 {
					return errors.New("--agent removes one agent's hooks everywhere: drop --all and --enrol")
				}
				return uninstallAgents(cmd, home, cfg, agentNames, yes)
			}
			var roots []string
			var current config.Repo
			patterns := cfg.RemotePatterns
			switch {
			case all:
				for _, r := range cfg.Repos {
					roots = append(roots, r.Root)
				}
				patterns = nil
			case len(unenrol) > 0:
				for _, p := range unenrol {
					p = strings.ToLower(strings.TrimSpace(p))
					if !slices.Contains(patterns, p) {
						return fmt.Errorf("no pattern %q to remove, the patterns are: %s", p, strings.Join(cfg.RemotePatterns, ", "))
					}
					patterns = slices.DeleteFunc(slices.Clone(patterns), func(q string) bool { return q == p })
				}
			default:
				cwd, err := os.Getwd()
				if err != nil {
					return fmt.Errorf("current directory: %w", err)
				}
				if current, err = capture.Enroll(cmd.Context(), cwd); err != nil {
					return err
				}
				roots = []string{current.Root}
			}
			remaining := slices.DeleteFunc(slices.Clone(cfg.Repos), func(r config.Repo) bool { return slices.Contains(roots, r.Root) })
			dropShared := all || (len(remaining) == 0 && len(patterns) == 0)
			dropOTel := cfg.OTel != nil && dropShared
			dropUserHooks := cfg.UserHooks != nil && dropShared

			u := newUI(cmd.OutOrStdout())
			for _, p := range cfg.RemotePatterns {
				if !slices.Contains(patterns, p) {
					u.println("Stop recording repositories whose origin remote matches " + p)
				}
			}
			for _, root := range roots {
				u.println("Remove the Euthyne hooks from " + filepath.Join(root, ".claude", "settings.local.json"))
			}
			if dropUserHooks {
				u.println("Remove the Euthyne hooks from " + cfg.UserHooks.Settings)
			}
			for _, a := range installedAgents(cfg) {
				for _, root := range roots {
					if !a.userOnly() {
						u.println("Remove the Euthyne " + a.label + " hooks from " + a.repoSettings(root))
					}
				}
				if h := a.userHooks(cfg); h != nil && dropShared {
					u.println("Remove the Euthyne " + a.label + " hooks from " + h.Settings)
				}
			}
			if dropOTel {
				u.println("Remove the telemetry lines init added to " + cfg.OTel.Settings)
			}
			if all {
				u.println("Withdraw your recording consent on this device and on " + resolveServer("", cfg))
			}
			if !yes {
				confirmed, interactive := askTTY("Type yes to remove: ")
				if !interactive {
					return errors.New("no terminal to confirm: pass --yes to remove")
				}
				if !confirmed {
					return errors.New("nothing removed")
				}
			}
			if all && cfg.Device != "" {
				if err := g.withdrawConsent(cmd, u, &cfg); err != nil {
					return fmt.Errorf("%w: nothing was removed, run euthyne uninstall --all again once the server is reachable", err)
				}
			}
			for _, root := range roots {
				removed, err := removeHooks(filepath.Join(root, ".claude", "settings.local.json"))
				if err != nil {
					return err
				}
				if exclude, err := gitExcludeFile(root); err == nil {
					if err := unexcludeFromGit(exclude, ".claude/settings.local.json"); err != nil {
						return err
					}
				}
				if removed {
					u.ok("Hooks removed from %s", root)
				} else {
					u.ok("No Euthyne hooks left in %s", root)
				}
				for _, a := range installedAgents(cfg) {
					removed, err := a.removeRepo(&cfg, root)
					if err != nil {
						return err
					}
					if removed {
						u.ok("%s hooks removed from %s", a.label, root)
					}
				}
			}
			cfg.Repos = remaining
			cfg.RemotePatterns = patterns
			if current.Root != "" {
				if _, still := (config.Config{RemotePatterns: patterns}).Covers(current.Root, current.Remote); still {
					u.warn("%s still matches %s and stays recorded: remove the pattern with euthyne uninstall --enrol <pattern>", current.Root, strings.Join(patterns, ", "))
				}
			}
			if dropUserHooks {
				removed, err := removeHooks(cfg.UserHooks.Settings)
				if err != nil {
					return err
				}
				if err := deleteBackups(backupDir(home), cfg.UserHooks.Backups); err != nil {
					return err
				}
				if removed {
					u.ok("Hooks removed from %s %s", cfg.UserHooks.Settings, u.muted("(backups deleted)"))
				}
				cfg.UserHooks = nil
			}
			if dropOTel {
				secret, err := otel.ReadSecret(home)
				if err != nil {
					return fmt.Errorf("receiver secret: %w", err)
				}
				kept, err := removeOTelLines(cfg.OTel, secret, backupDir(home), time.Now())
				if err != nil {
					return err
				}
				u.ok("Telemetry lines removed from %s %s", cfg.OTel.Settings, u.muted("(backups deleted)"))
				for _, key := range kept {
					u.warn("%s was changed since init and is left in %s", key, cfg.OTel.Settings)
				}
				cfg.OTel = nil
			}
			if dropShared {
				for _, a := range installedAgents(cfg) {
					if err := a.removeUser(u, home, &cfg); err != nil {
						return err
					}
				}
			}
			if all {
				for _, a := range agents {
					_ = os.Remove(seenPath(home, a.harness))
				}
				cfg.Consent = nil
				cfg.Agents = nil
				u.ok("Recording stopped on this device")
			}
			return config.Save(home, cfg)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "remove without asking")
	cmd.Flags().StringArrayVar(&unenrol, "enrol", nil, "remove this --enrol pattern and stop recording the repositories it matched")
	cmd.Flags().StringArrayVar(&agentNames, "agent", nil, "remove only this agent's hooks, from every enrolled repository and your user settings, and stop recording it (codex, cursor, grok-build, copilot, opencode, devin-desktop, gemini-cli, antigravity or hermes)")
	cmd.Flags().BoolVar(&all, "all", false, "every enrolled repository and pattern, the user-level hooks and telemetry lines, and your consent on this device")
	return cmd
}

func (g *globals) withdrawConsent(cmd *cobra.Command, u ui, cfg *config.Config) error {
	server := resolveServer("", *cfg)
	if err := config.CheckServer(server); err != nil {
		return err
	}
	store, err := g.keyStore()
	if err != nil {
		return err
	}
	token, err := store.Get(deviceTokenName)
	if errors.Is(err, keys.ErrNotFound) {
		u.warn("No device token on this machine: nothing to withdraw on %s", server)
		return nil
	}
	if err != nil {
		return fmt.Errorf("device token: %w", err)
	}
	client := apiclient.Client{BaseURL: server, HTTP: httpClient(), DeviceToken: string(token)}
	switch withdrawn, err := client.WithdrawConsent(cmd.Context()); {
	case errors.Is(err, apiclient.ErrDeviceRejected):
		u.warn("%s no longer accepts this device, so nothing is left to withdraw there", server)
	case err != nil:
		return fmt.Errorf("withdraw consent on %s: %w", server, err)
	default:
		u.ok("Consent withdrawn on %s at %s, device %s revoked", server, withdrawn.WithdrawnAt.Format(time.RFC3339), u.proof(withdrawn.Device))
	}
	if _, err := keys.ReplaceDeviceKey(store, rand.Reader); err != nil {
		return err
	}
	cfg.Device = ""
	return nil
}
