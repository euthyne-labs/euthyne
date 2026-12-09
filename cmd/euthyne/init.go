package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/apiclient"
	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/otel"
	"github.com/spf13/cobra"
)

const (
	hooksRepo       = "repo"
	hooksUser       = "user"
	userHooksPrompt = "Install the Claude Code hooks in your user settings (%s) so they run in every project? Only enrolled repositories are recorded either way.\nType yes for every project, anything else for this repository only: "
)

type initJSON struct {
	Enrolled       bool            `json:"enrolled"`
	Server         string          `json:"server"`
	Org            string          `json:"org"`
	Human          string          `json:"human,omitempty"`
	Device         string          `json:"device"`
	Repo           string          `json:"repo"`
	Hooks          string          `json:"hooks"`
	HookSettings   string          `json:"hook_settings"`
	Agents         []agentInitJSON `json:"agents"`
	RemotePatterns []string        `json:"remote_patterns,omitempty"`
	Consent        *config.Consent `json:"consent"`
	Telemetry      telemetryJSON   `json:"telemetry"`
	TestReceipt    *testReceipt    `json:"test_receipt,omitempty"`
}

type agentInitJSON struct {
	Name         string `json:"name"`
	Hooks        string `json:"hooks"`
	HookSettings string `json:"hook_settings"`
	Scope        string `json:"scope"`
}

type telemetryJSON struct {
	Enabled  bool   `json:"enabled"`
	Port     int    `json:"port,omitempty"`
	Settings string `json:"settings,omitempty"`
	Note     string `json:"note,omitempty"`
}

type testReceipt struct {
	ID        string `json:"id"`
	Session   string `json:"session"`
	Dashboard string `json:"dashboard,omitempty"`
}

var openTTY = func() (io.ReadWriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

func askTTY(question string) (bool, bool) {
	tty, err := openTTY()
	if err != nil {
		return false, false
	}
	defer tty.Close()
	_, _ = fmt.Fprint(tty, question)
	return readAcceptance(bufio.NewReader(tty)), true
}

func newInitCmd(g *globals) *cobra.Command {
	var server, token, hooksScope string
	var enrol, agentNames []string
	var tokenStdin, yes, acceptRecording, noOTel, rotateOTel, asJSON, noBrowser bool
	var otelPort int
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Accept recording, sign this device in, enrol the current repository and install the hooks",
		Long:  "Shows exactly what Euthyne records and asks you, on your terminal, to accept it. Then signs this device in through your browser (or redeems a one-time enrolment token), enrols the current git repository, installs the Claude Code hooks, asks before adding Claude Code telemetry lines to your user settings, and signs a test receipt. The hooks go in .claude/settings.local.json, or with --hooks user in your user settings so they run in every project. With --agent codex it shows what it records from Codex, asks you to accept that too, and installs the Codex hooks in .codex/hooks.json (or ~/.codex/hooks.json with --hooks user); Codex then runs them once you trust them in /hooks. With --agent cursor it does the same for Cursor, in .cursor/hooks.json (or ~/.cursor/hooks.json with --hooks user), which the Cursor editor and the cursor-agent CLI both run. With --agent copilot it does the same for GitHub Copilot CLI, in .github/hooks/euthyne.json (or ~/.copilot/hooks/euthyne.json with --hooks user); Copilot CLI loads them when it starts, in a folder you trusted. With --agent opencode it writes a small plugin to .opencode/plugins/euthyne.js (or ~/.config/opencode/plugins/euthyne.js with --hooks user) that pipes each OpenCode event to euthyne hook opencode; OpenCode loads it the next time it starts. With --agent devin-desktop it does the same for Devin Desktop, in .devin/hooks.json (or ~/.codeium/windsurf/hooks.json with --hooks user); Devin Desktop runs them in trusted workspaces, never in Restricted Mode. With --agent gemini-cli it does the same for Gemini CLI, in .gemini/settings.json (or ~/.gemini/settings.json with --hooks user). With --agent antigravity it does the same for Google Antigravity, in .agents/hooks.json (or its user hooks file with --hooks user), which the Antigravity CLI, app and IDE all run. With --agent hermes it does the same for Hermes Agent, always in ~/.hermes/config.yaml (or $HERMES_HOME/config.yaml) since Hermes has no per-repository hooks file; Hermes runs them once you approve them. Either way only enrolled repositories are recorded: this one, the others you ran init in, and any repository whose origin remote matches an --enrol pattern. Nothing is recorded until you accept. --yes answers the other questions; only you or --accept-recording accept recording.",
		Example: `  # first run on a machine: sign in through the browser
  euthyne init

  # or with a one-time token from your admin, piped so it never lands in shell history
  euthyne init --token-stdin < enrol-token.txt

  # hooks for every project, recording every repository of your GitHub org
  euthyne init --hooks user --enrol 'github.com/your-org/*'

  # record Codex as well as Claude Code in this repository
  euthyne init --agent claude-code --agent codex

  # unattended setup run by a person who read the terms
  euthyne init --yes --accept-recording --token-stdin --json < enrol-token.txt`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			if hooksScope != "" && hooksScope != hooksRepo && hooksScope != hooksUser {
				return fmt.Errorf("--hooks %q: want %s or %s", hooksScope, hooksRepo, hooksUser)
			}
			patterns := make([]string, 0, len(enrol))
			for _, p := range enrol {
				p = strings.ToLower(strings.TrimSpace(p))
				if err := config.CheckRemotePattern(p); err != nil {
					return err
				}
				patterns = append(patterns, p)
			}
			if hooksScope == hooksRepo && len(patterns) > 0 {
				return errors.New("--enrol needs the hooks in your user settings, so they run in the matching repositories: drop --hooks repo")
			}
			selected, err := selectAgents(agentNames)
			if err != nil {
				return err
			}
			withClaude := slices.ContainsFunc(selected, func(a agentSpec) bool { return a.harness == harnessClaudeCode })
			store, err := g.keyStore()
			if err != nil {
				return err
			}
			cwd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("current directory: %w", err)
			}
			repo, err := capture.Enroll(cmd.Context(), cwd)
			if err != nil {
				return err
			}
			cfg, err := config.Load(home)
			if err != nil && !errors.Is(err, config.ErrNotInitialized) {
				return err
			}
			paths, err := mandate.DefaultPaths(repo.Root)
			if err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			if asJSON {
				out = cmd.ErrOrStderr()
			}
			u := newUI(out)
			resolved := resolveServer(server, cfg)
			fromArgs := token != ""
			switch {
			case tokenStdin:
				line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if err != nil && line == "" {
					return errors.New("--token-stdin: no token on stdin")
				}
				token = strings.TrimSpace(line)
				fromArgs = false
			case token == "":
				token = strings.TrimSpace(os.Getenv("EUTHYNE_ENROL_TOKEN"))
			}
			if fromArgs {
				u.warn("--token leaves the enrolment token in your shell history and process list: use --token-stdin or EUTHYNE_ENROL_TOKEN next time")
			}
			if !cfg.Consented() {
				u.println(fmt.Sprintf(consentText, resolved, paths.UserSettings()))
				u.println("")
				if acceptRecording {
					u.warn("--accept-recording: accepting the terms above")
				} else {
					accepted, interactive := askTTY("Type yes to accept and start recording: ")
					if !interactive {
						return errors.New("recording consent needs you: run euthyne init in a terminal, or pass --accept-recording to accept the terms printed above (--yes does not accept them)")
					}
					if !accepted {
						return errors.New("recording not accepted: nothing was installed and nothing will be recorded")
					}
				}
			}
			addenda, err := acceptAgents(u, cfg, selected, acceptRecording)
			if err != nil {
				return err
			}
			accepted := &config.Consent{Version: config.ConsentVersion, Surface: config.ConsentCLI, AcceptedAt: time.Now().UTC().Format(time.RFC3339)}
			if cfg.Consented() {
				accepted = cfg.Consent
			}
			apiConsent := &apiclient.Consent{TextVersion: accepted.Version, Surface: accepted.Surface, AcceptedAt: accepted.AcceptedAt}

			device, err := keys.LoadOrCreateDevice(store, rand.Reader)
			if err != nil {
				return fmt.Errorf("device key: %w", err)
			}
			switch {
			case cfg.Device == device.Fingerprint() && token == "" && cfg.Consented():
			case cfg.Device == device.Fingerprint() && token == "":
				if err := config.CheckServer(resolved); err != nil {
					return err
				}
				deviceToken, err := store.Get(deviceTokenName)
				if err != nil {
					return fmt.Errorf("device token: %w", err)
				}
				client := apiclient.Client{BaseURL: resolved, HTTP: httpClient(), DeviceToken: string(deviceToken)}
				if _, err := client.RecordConsent(cmd.Context(), *apiConsent); err != nil {
					return err
				}
			case token == "":
				if cfg, err = g.deviceLogin(cmd.Context(), u, home, cfg, resolved, apiConsent, !noBrowser); err != nil {
					return err
				}
			default:
				if err := config.CheckServer(resolved); err != nil {
					return err
				}
				client := apiclient.Client{BaseURL: resolved, HTTP: httpClient()}
				enrolled, err := client.EnrolWithConsent(cmd.Context(), token, device.Key, apiConsent)
				if err != nil {
					return err
				}
				if enrolled.Device != device.Fingerprint() {
					return fmt.Errorf("server enrolled device %s, this machine holds %s", enrolled.Device, device.Fingerprint())
				}
				if err := store.Put(deviceTokenName, []byte(enrolled.DeviceToken)); err != nil {
					return fmt.Errorf("store device token: %w", err)
				}
				cfg.Org, cfg.Human, cfg.Device, cfg.Server = enrolled.Org, enrolled.Human, enrolled.Device, resolved
				u.ok("Device %s enrolled with %s", u.proof(device.Fingerprint()), resolved)
			}
			accepted.Org = cfg.Org
			cfg.Consent = accepted
			cfg.Enroll(repo)
			if key := g.explicitLogKey(); key != "" {
				cfg.LogKey = key
			}

			for _, p := range patterns {
				if !slices.Contains(cfg.RemotePatterns, p) {
					cfg.RemotePatterns = append(cfg.RemotePatterns, p)
				}
			}
			for _, name := range addenda {
				agent, _ := cfg.Agent(name)
				agent.Name, agent.Version, agent.AcceptedAt = name, config.ConsentVersion, time.Now().UTC().Format(time.RFC3339)
				cfg.SetAgent(agent)
			}
			scopes, err := hookScopes(cfg, selected, hooksScope, len(patterns) > 0, yes)
			if err != nil {
				return err
			}
			for _, a := range selected {
				if err := a.preflight(repo.Root, scopes[a.harness]); err != nil {
					return err
				}
			}
			inherited := map[string]string{}
			for _, a := range selected {
				if scopes[a.harness] || a.userOnly() {
					continue
				}
				path, err := a.target(repo.Root, true)
				if err != nil {
					return err
				}
				if a.hooksIn(path) {
					inherited[a.harness] = path
					if a.missingHooks(path) {
						u.warn("%s hooks in %s are incomplete, so some events won't be recorded. Run euthyne init --hooks user to add the missing ones", a.label, path)
					}
				}
			}
			userLevel := scopes[harnessClaudeCode]
			var otelNote, userSettings string
			if withClaude {
				if userSettings, err = settingsTarget(paths.UserSettings()); err != nil {
					return err
				}
				if otelNote, err = setUpOTel(cmd, u, home, &cfg, userSettings, otelPort, yes, noOTel, rotateOTel); err != nil {
					return err
				}
			}

			hookSettings := filepath.Join(repo.Root, ".claude", "settings.local.json")
			var installed bool
			var others []agentResult
			switch {
			case !withClaude:
			case inherited[harnessClaudeCode] != "":
				hookSettings = inherited[harnessClaudeCode]
			case userLevel:
				hookSettings = userSettings
				var backup string
				var reformatted bool
				if installed, backup, reformatted, err = installUserHooks(hookSettings, currentHookCommand(), backupDir(home), time.Now()); err != nil {
					return err
				}
				if cfg.UserHooks == nil {
					cfg.UserHooks = &config.UserHooks{}
				}
				cfg.UserHooks.Settings = hookSettings
				if backup != "" {
					cfg.UserHooks.Backups = append(cfg.UserHooks.Backups, backup)
				}
				if reformatted {
					u.warn("%s was rewritten as 2-space JSON, your previous version is in %s", hookSettings, backup)
				}
			default:
				if installed, err = installHooks(hookSettings, currentHookCommand()); err != nil {
					return err
				}
				exclude, err := gitExcludeFile(repo.Root)
				if err != nil {
					return err
				}
				if err := excludeFromGit(exclude, ".claude/settings.local.json"); err != nil {
					return err
				}
			}
			for _, a := range selected {
				if a.harness == harnessClaudeCode {
					continue
				}
				if path := inherited[a.harness]; path != "" {
					others = append(others, agentResult{spec: a, settings: path, user: true, inherited: true})
					continue
				}
				if err := config.Save(home, cfg); err != nil {
					return err
				}
				res, err := a.install(u, home, &cfg, repo.Root, scopes[a.harness])
				if err != nil {
					return err
				}
				others = append(others, res)
			}
			var deduped, doubled []string
			for _, a := range selected {
				if !scopes[a.harness] || a.userOnly() {
					continue
				}
				removed, err := a.removeRepo(&cfg, repo.Root)
				if err != nil {
					return err
				}
				if removed {
					deduped = append(deduped, fmt.Sprintf("%s hooks removed from %s %s", a.label, a.repoSettings(repo.Root), u.muted("(they run from your user settings, so each action is recorded once)")))
				}
				var paths []string
				for _, r := range cfg.Repos {
					if path := a.repoSettings(r.Root); r.Root != repo.Root && a.hooksIn(path) {
						paths = append(paths, path)
					}
				}
				if len(paths) > 0 {
					doubled = append(doubled, fmt.Sprintf("%s hooks also run from %s, so actions there are recorded twice: run euthyne init --hooks user in those repositories", a.label, strings.Join(paths, ", ")))
				}
			}
			if err := config.Save(home, cfg); err != nil {
				return err
			}

			u.ok("Recording accepted %s", u.muted("(terms "+cfg.Consent.Version+", "+cfg.Consent.AcceptedAt+")"))
			remote := repo.Remote
			if remote == "" {
				remote = "no origin remote"
			}
			u.ok("Enrolled %s %s", repo.Root, u.muted("("+remote+")"))
			identity := "org " + cfg.Org
			if cfg.Human != "" {
				identity += ", user " + cfg.Human
			}
			u.ok("Receipts are signed for %s %s", identity, u.muted("(device key in "+g.keystore+")"))
			hooks := "already installed"
			where := u.muted("(git-ignored)")
			if userLevel {
				where = u.muted("(every project, only enrolled repositories are recorded)")
			}
			var agentsOut []agentInitJSON
			if withClaude {
				claudeUser := userLevel || inherited[harnessClaudeCode] != ""
				switch {
				case inherited[harnessClaudeCode] != "":
					u.ok("Claude Code hooks already run from your user settings %s %s", hookSettings, u.muted("(none added to .claude/settings.local.json, so each action is recorded once)"))
				case installed:
					hooks = "installed"
					u.ok("Claude Code hooks installed in %s %s", hookSettings, where)
				default:
					u.ok("Claude Code hooks already in %s %s", hookSettings, where)
				}
				agentsOut = append(agentsOut, agentInitJSON{Name: harnessClaudeCode, Hooks: hooks, HookSettings: hookSettings, Scope: scopeName(claudeUser)})
			}
			for _, r := range others {
				r.print(u)
				agentsOut = append(agentsOut, r.json())
			}
			for _, line := range deduped {
				u.ok("%s", line)
			}
			for _, line := range doubled {
				u.warn("%s", line)
			}
			if !withClaude && len(agentsOut) > 0 {
				hooks, hookSettings = agentsOut[0].Hooks, agentsOut[0].HookSettings
			}
			if len(cfg.RemotePatterns) > 0 {
				u.ok("Also recording any repository whose origin remote matches %s", strings.Join(cfg.RemotePatterns, ", "))
			}
			telemetry := telemetryJSON{Note: otelNote}
			switch {
			case cfg.OTel != nil:
				telemetry = telemetryJSON{Enabled: true, Port: cfg.OTel.Port, Settings: cfg.OTel.Settings}
				u.ok("Tokens and cost: Claude Code telemetry goes to %s %s", otel.Addr(cfg.OTel.Port), u.muted("(lines in "+cfg.OTel.Settings+", bearer secret in "+filepath.Join(home, otel.SecretFile)+", applies from the next claude start)"))
			case otelNote != "":
				u.warn("Tokens and cost not recorded: %s", otelNote)
			}
			for _, r := range others {
				r.preview(u, repo.Root)
			}
			if c, err := mandate.Capture(paths); err == nil && withClaude {
				mode := c.DefaultMode
				if mode == "" {
					mode = "not set in settings"
				}
				servers := make([]string, 0, len(c.MCPServers))
				for _, s := range c.MCPServers {
					servers = append(servers, s.Name)
				}
				mcp := "none"
				if len(servers) > 0 {
					mcp = strings.Join(servers, ", ")
				}
				u.println(u.muted(fmt.Sprintf("Mandate preview: mode %s · %d allow · %d ask · %d deny · MCP %s · sandbox %s", mode, len(c.Allow), len(c.Ask), len(c.Deny), mcp, onOff(c.Sandbox.Enabled))))
			}

			test, err := capture.RecordTest(capture.Config{Home: home, Keys: store, Trusted: cfg, Claude: paths, Now: time.Now, Random: rand.Reader})
			if err != nil {
				return fmt.Errorf("sign the test receipt: %w", err)
			}
			tr := &testReceipt{ID: test.ID, Session: test.Session, Dashboard: dashboardURL(cfg.Server, test.Session)}
			if tr.Dashboard != "" {
				u.ok("Test receipt %s signed, it shows at %s once synced", u.proof(test.ID), tr.Dashboard)
			} else {
				u.ok("Test receipt %s signed %s", u.proof(test.ID), u.muted("(set EUTHYNE_APP_URL to print its dashboard link)"))
			}
			if err := startSync(home, g.keystore, time.Now()); err != nil {
				u.warn("Background sync not started: %v", err)
			}
			u.println(u.muted("Feedback or something you need? Write to hello@euthyne.com"))
			if !asJSON {
				return nil
			}
			raw, err := json.Marshal(initJSON{
				Enrolled: true, Server: cfg.Server, Org: cfg.Org, Human: cfg.Human, Device: cfg.Device, Repo: repo.Root,
				Hooks: hooks, HookSettings: hookSettings, Agents: agentsOut, RemotePatterns: cfg.RemotePatterns, Consent: cfg.Consent, Telemetry: telemetry, TestReceipt: tr,
			})
			if err != nil {
				return fmt.Errorf("encode init result: %w", err)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return err
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Euthyne API base URL (env EUTHYNE_SERVER, default the enrolled server, else "+defaultServer+")")
	cmd.Flags().StringVar(&token, "token", "", "one-time enrolment token; prefer --token-stdin or EUTHYNE_ENROL_TOKEN, an argument lands in shell history")
	cmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read the one-time enrolment token from the first line of stdin")
	cmd.Flags().BoolVar(&yes, "yes", false, "answer yes to the setup questions; does not accept recording")
	cmd.Flags().BoolVar(&acceptRecording, "accept-recording", false, "accept the recording terms printed above without a terminal prompt")
	cmd.Flags().BoolVar(&noOTel, "no-otel", false, "do not add Claude Code telemetry to your user settings: no tokens or cost are recorded")
	cmd.Flags().BoolVar(&rotateOTel, "rotate-otel", false, "replace the local receiver's bearer secret in your user settings")
	cmd.Flags().IntVar(&otelPort, "otel-port", otel.DefaultPort, "port of the local OpenTelemetry receiver on 127.0.0.1")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print one JSON object on stdout, everything else on stderr")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the sign-in link instead of opening a browser")
	cmd.Flags().StringVar(&hooksScope, "hooks", "", "where the hooks go: repo (.claude/settings.local.json) or user (your user settings, every project); asked when not set")
	cmd.Flags().StringArrayVar(&enrol, "enrol", nil, "also record every repository whose origin remote matches this pattern, e.g. 'github.com/your-org/*'; implies --hooks user")
	cmd.Flags().StringArrayVar(&agentNames, "agent", nil, "coding agent to install the hooks for: claude-code (default), codex, cursor, grok-build, copilot, opencode, devin-desktop, gemini-cli, antigravity or hermes; repeat for several")
	return cmd
}

func dashboardURL(server, session string) string {
	base := strings.TrimSpace(os.Getenv("EUTHYNE_APP_URL"))
	if base == "" {
		u, err := url.Parse(server)
		if err != nil || !strings.HasPrefix(u.Host, "api.") {
			return ""
		}
		base = (&url.URL{Scheme: u.Scheme, Host: "app." + strings.TrimPrefix(u.Host, "api.")}).String()
	}
	return strings.TrimSuffix(base, "/") + "/dashboard/sessions/" + url.PathEscape(session)
}

func setUpOTel(cmd *cobra.Command, u ui, home string, cfg *config.Config, settings string, port int, yes, skip, rotate bool) (string, error) {
	now := time.Now()
	if cfg.OTel != nil {
		if !rotate {
			return "", nil
		}
		secret, err := otel.NewSecret()
		if err != nil {
			return "", err
		}
		backup, err := rotateOTelSecret(cfg.OTel, secret, backupDir(home), now)
		if err != nil {
			return "", err
		}
		if err := otel.WriteSecret(home, secret); err != nil {
			return "", err
		}
		u.ok("Receiver secret rotated %s", u.muted("(previous settings saved to "+backup+")"))
		return "", nil
	}
	if skip {
		return "skipped with --no-otel", nil
	}
	u.println("")
	u.println(otelPrompt)
	if yes {
		u.warn("--yes: adding the telemetry lines on your behalf")
	} else {
		added, interactive := askTTY("Type yes to add it: ")
		if !interactive {
			return "no terminal to ask: run euthyne init in a terminal, or pass --yes, to add the telemetry lines", nil
		}
		if !added {
			return "not added to your user settings; run euthyne init again to add it", nil
		}
	}
	secret, err := otel.ReadSecret(home)
	if err != nil {
		if secret, err = otel.NewSecret(); err != nil {
			return "", err
		}
	}
	if err := otel.WriteSecret(home, secret); err != nil {
		return "", err
	}
	chosen, note := chooseOTelPort(cmd.Context(), port, secret)
	if note != "" {
		u.warn("%s", note)
	}
	installed, conflict, backup, err := installOTelLines(settings, chosen, secret, backupDir(home), now)
	if err != nil || conflict != "" {
		return conflict, err
	}
	cfg.OTel = installed
	if backup != "" {
		u.ok("Previous user settings saved to %s %s", backup, u.muted("(0600, deleted by euthyne uninstall)"))
	}
	return "", nil
}

func chooseOTelPort(ctx context.Context, want int, secret string) (int, string) {
	if ln, err := net.Listen("tcp", otel.Addr(want)); err == nil {
		_ = ln.Close()
		return want, ""
	}
	if otel.IsOurs(ctx, want, secret) {
		return want, ""
	}
	ln, err := net.Listen("tcp", otel.Addr(0))
	if err != nil {
		return want, fmt.Sprintf("port %d is held by another program and no free port was found", want)
	}
	defer func() { _ = ln.Close() }()
	got := ln.Addr().(*net.TCPAddr).Port
	return got, fmt.Sprintf("port %d is held by another program, using %d for the receiver", want, got)
}

func backupDir(home string) string {
	return filepath.Join(home, "backups")
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func gitExcludeFile(root string) (string, error) {
	out, err := exec.Command("git", "-C", root, "rev-parse", "--git-path", "info/exclude").Output()
	if err != nil {
		return "", fmt.Errorf("locate the git exclude file of %s: %w", root, err)
	}
	p := strings.TrimSpace(string(out))
	if !filepath.IsAbs(p) {
		p = filepath.Join(root, p)
	}
	return p, nil
}
