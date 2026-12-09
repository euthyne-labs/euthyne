package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/spf13/cobra"
)

type agentSpec struct {
	harness    string
	marker     string
	label      string
	events     []string
	toolEvents map[string]bool
	timeouts   map[string]int
	pre        string
	preArg     bool
	preFields  map[string]any
	flat       bool
	eventArg   bool
	repoFile   string
	backupName string
	trustHint  string
	repoTrust  bool
	consent    string
	plugin     bool
	yaml       bool
	userFile   func() (string, error)
	preview    func(root string) (string, error)
	cascade    bool
	absolute   bool
	repoCheck  func(root string) error
	addTo      func(a agentSpec, path string, file *object, command string) (bool, error)
	removeFrom func(a agentSpec, path string, file *object) (bool, error)
}

var claudeAgent = agentSpec{
	harness:    harnessClaudeCode,
	marker:     harnessClaude,
	label:      "Claude Code",
	events:     hookEvents,
	toolEvents: toolHookEvents,
	pre:        "PreToolUse",
	preFields:  map[string]any{"onFailure": "block"},
	repoFile:   ".claude/settings.local.json",
	backupName: "claude-settings",
	userFile: func() (string, error) {
		paths, err := mandate.DefaultPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserSettings(), nil
	},
}

func (a agentSpec) hookArgs() string { return "hook " + a.harness }

func (a agentSpec) defaultCommand() string { return "euthyne " + a.hookArgs() }

func (a agentSpec) userOnly() bool { return a.repoFile == "" }

func (a agentSpec) repoSettings(root string) string {
	return filepath.Join(root, filepath.FromSlash(a.repoFile))
}

func (a agentSpec) entry(event, command string) map[string]any {
	if a.cascade {
		return map[string]any{"command": command, "show_output": false}
	}
	if a.eventArg || a.preArg && event == a.pre {
		command += " " + event
	}
	e := map[string]any{"type": "command", "command": command}
	if t, ok := a.timeouts[event]; ok {
		e["timeout"] = t
	}
	if event == a.pre {
		maps.Copy(e, a.preFields)
	}
	return e
}

func (a agentSpec) enforces() bool { return a.pre != "" }

var agents = []agentSpec{claudeAgent, codexAgent, cursorAgent, grokAgent, copilotAgent, openCodeAgent, devinAgent, geminiAgent, antigravityAgent, hermesAgent}

const gitBinary = "git"

func agentNamed(name string) (agentSpec, error) {
	for _, a := range agents {
		if a.harness == name {
			return a, nil
		}
	}
	names := make([]string, len(agents))
	for i, a := range agents {
		names[i] = a.harness
	}
	return agentSpec{}, fmt.Errorf("--agent %q: want %s or %s", name, strings.Join(names[:len(names)-1], ", "), names[len(names)-1])
}

func selectAgents(names []string) ([]agentSpec, error) {
	if len(names) == 0 {
		return []agentSpec{claudeAgent}, nil
	}
	var out []agentSpec
	for _, n := range names {
		a, err := agentNamed(strings.ToLower(strings.TrimSpace(n)))
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(out, func(b agentSpec) bool { return b.harness == a.harness }) {
			out = append(out, a)
		}
	}
	return out, nil
}

func acceptAgents(u ui, cfg config.Config, selected []agentSpec, acceptRecording bool) ([]string, error) {
	var accepted []string
	for _, a := range selected {
		if a.consent == "" {
			continue
		}
		if cfg.AgentAccepted(a.harness) {
			continue
		}
		u.println("")
		u.println(a.consent)
		u.println("")
		if acceptRecording {
			u.warn("--accept-recording: accepting the %s terms above", a.label)
		} else {
			yes, interactive := askTTY("Type yes to also record " + a.label + ": ")
			if !interactive {
				return nil, fmt.Errorf("recording %s needs you: run euthyne init in a terminal, or pass --accept-recording to accept the terms printed above", a.label)
			}
			if !yes {
				return nil, fmt.Errorf("%s recording not accepted: nothing was installed", a.label)
			}
		}
		accepted = append(accepted, a.harness)
	}
	return accepted, nil
}

func (a agentSpec) userHooks(cfg config.Config) *config.UserHooks {
	if a.harness == harnessClaudeCode {
		return cfg.UserHooks
	}
	if installed, ok := cfg.Agent(a.harness); ok {
		return installed.UserHooks
	}
	return nil
}

func hookScopes(cfg config.Config, selected []agentSpec, scope string, patterns, yes bool) (map[string]bool, error) {
	user := map[string]bool{}
	var ask []agentSpec
	for _, a := range selected {
		user[a.harness] = a.userOnly() || scope == hooksUser || patterns || (scope == "" && a.userHooks(cfg) != nil)
		if scope == "" && !user[a.harness] && !yes {
			ask = append(ask, a)
		}
	}
	if len(ask) == 0 {
		return user, nil
	}
	var prompt string
	if len(ask) == 1 && ask[0].harness == harnessClaudeCode {
		paths, err := mandate.DefaultPaths("")
		if err != nil {
			return nil, err
		}
		prompt = fmt.Sprintf(userHooksPrompt, paths.UserSettings())
	} else {
		labels, files := make([]string, len(ask)), make([]string, len(ask))
		for i, a := range ask {
			f, err := a.userFile()
			if err != nil {
				return nil, err
			}
			labels[i], files[i] = a.label, f
		}
		prompt = fmt.Sprintf(agentsUserPrompt, strings.Join(labels, " and "), strings.Join(files, ", "))
	}
	answer, _ := askTTY(prompt)
	for _, a := range ask {
		user[a.harness] = answer
	}
	return user, nil
}

const agentsUserPrompt = "Install the %s hooks in your user settings (%s) so they run in every project? Only enrolled repositories are recorded either way.\nType yes for every project, anything else for this repository only: "

func scopeName(user bool) string {
	if user {
		return hooksUser
	}
	return hooksRepo
}

type agentResult struct {
	spec      agentSpec
	settings  string
	user      bool
	installed bool
	inherited bool
}

func (a agentSpec) target(root string, user bool) (string, error) {
	if !user && !a.userOnly() {
		return a.repoSettings(root), nil
	}
	file, err := a.userFile()
	if err != nil {
		return "", err
	}
	return settingsTarget(file)
}

func (a agentSpec) preflight(root string, user bool) error {
	path, err := a.target(root, user)
	if err != nil {
		return err
	}
	if a.yaml {
		return a.checkYAMLHooks(path)
	}
	if !user && a.harness != harnessClaudeCode && trackedFile(root, a.repoFile) {
		return fmt.Errorf("%s is tracked in the repository, so the %s hooks would land in a file your team shares: run euthyne init with --hooks user", path, a.label)
	}
	if !user && a.repoCheck != nil {
		if err := a.repoCheck(root); err != nil {
			return err
		}
	}
	if a.plugin {
		return a.checkPlugin(path)
	}
	o, err := readObject(path)
	if err != nil {
		return err
	}
	_, err = a.addHooks(path, &o, a.defaultCommand())
	return err
}

func trackedFile(root, rel string) bool {
	return exec.Command(gitBinary, "-C", root, "ls-files", "--error-unmatch", "--", rel).Run() == nil
}

func notCreated(paths ...string) []string {
	var missing []string
	for _, p := range paths {
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, p)
		}
	}
	return missing
}

func (a agentSpec) install(u ui, home string, cfg *config.Config, root string, user bool) (agentResult, error) {
	installed, _ := cfg.Agent(a.harness)
	command := a.currentCommand()
	res := agentResult{spec: a, user: user}
	path, err := a.target(root, user)
	if err != nil {
		return res, err
	}
	res.settings = path
	missing := notCreated(filepath.Dir(filepath.Dir(path)), filepath.Dir(path), path)
	if user {
		changed, backup, reformatted, err := a.installUserHooks(path, command, backupDir(home), time.Now())
		if err != nil {
			return res, err
		}
		if installed.UserHooks == nil {
			installed.UserHooks = &config.UserHooks{}
		}
		installed.UserHooks.Settings = path
		if backup != "" {
			installed.UserHooks.Backups = append(installed.UserHooks.Backups, backup)
		}
		if reformatted {
			u.warn("%s was rewritten as 2-space JSON, your previous version is in %s and comes back on uninstall", path, backup)
		}
		res.installed = changed
	} else {
		if res.installed, err = a.installHooks(path, command); err != nil {
			return res, err
		}
		exclude, err := gitExcludeFile(root)
		if err != nil {
			return res, err
		}
		if !excluded(exclude, a.repoFile) {
			if err := excludeFromGit(exclude, a.repoFile); err != nil {
				return res, err
			}
			installed.Excludes = append(installed.Excludes, root)
		}
	}
	if res.installed {
		for _, p := range missing {
			if !slices.Contains(installed.Created, p) {
				installed.Created = append(installed.Created, p)
			}
		}
	}
	cfg.SetAgent(installed)
	return res, nil
}

func excluded(path, pattern string) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == pattern {
			return true
		}
	}
	return false
}

func (r agentResult) print(u ui) {
	where := u.muted("(git-ignored)")
	if r.user {
		where = u.muted("(every project, only enrolled repositories are recorded)")
	}
	switch {
	case r.inherited:
		u.ok("%s hooks already run from your user settings %s %s", r.spec.label, r.settings, u.muted("(none added to "+r.spec.repoFile+", so each action is recorded once)"))
	case r.installed:
		u.ok("%s hooks installed in %s %s", r.spec.label, r.settings, where)
	default:
		u.ok("%s hooks already in %s %s", r.spec.label, r.settings, where)
	}
	if r.spec.trustHint != "" && !(r.user && r.spec.repoTrust) {
		u.warn("%s runs new hooks only once you trust them: %s", r.spec.label, r.spec.trustHint)
	}
}

func (r agentResult) json() agentInitJSON {
	hooks := "already installed"
	if r.installed {
		hooks = "installed"
	}
	return agentInitJSON{Name: r.spec.harness, Hooks: hooks, HookSettings: r.settings, Scope: scopeName(r.user)}
}

func (r agentResult) preview(u ui, root string) {
	if r.spec.preview == nil {
		return
	}
	if line, err := r.spec.preview(root); err == nil {
		u.println(u.muted(r.spec.label + " mandate preview: " + line))
	}
}

func (a agentSpec) removeRepo(cfg *config.Config, root string) (bool, error) {
	if a.userOnly() {
		return false, nil
	}
	path := a.repoSettings(root)
	removed, err := a.removeHooks(path)
	if err != nil {
		return false, err
	}
	installed, ok := cfg.Agent(a.harness)
	if !ok {
		return removed, nil
	}
	if slices.Contains(installed.Excludes, root) {
		if exclude, err := gitExcludeFile(root); err == nil {
			if err := unexcludeFromGit(exclude, a.repoFile); err != nil {
				return removed, err
			}
		}
		installed.Excludes = slices.DeleteFunc(installed.Excludes, func(r string) bool { return r == root })
	}
	if err := dropCreated(&installed, path); err != nil {
		return removed, err
	}
	cfg.SetAgent(installed)
	return removed, nil
}

func (a agentSpec) hooksIn(path string) bool {
	if a.plugin {
		_, ours, _ := ownPlugin(path)
		return ours
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var v any
	return json.Unmarshal(raw, &v) == nil && a.mentionsHook(v)
}

func (a agentSpec) missingHooks(path string) bool {
	if a.plugin || a.yaml {
		return false
	}
	settings, err := readObject(path)
	if err != nil {
		return false
	}
	changed, err := a.addHooks(path, &settings, a.defaultCommand())
	return err == nil && changed
}

func (a agentSpec) mentionsHook(v any) bool {
	switch v := v.(type) {
	case string:
		return a.isHook(v)
	case []any:
		return slices.ContainsFunc(v, a.mentionsHook)
	case map[string]any:
		for _, e := range v {
			if a.mentionsHook(e) {
				return true
			}
		}
	}
	return false
}

func dropCreated(a *config.Agent, path string) error {
	if !slices.Contains(a.Created, path) {
		return nil
	}
	if err := removeIfEmptyObject(path); err != nil {
		return err
	}
	a.Created = slices.DeleteFunc(a.Created, func(p string) bool { return p == path })
	for dir := filepath.Dir(path); slices.Contains(a.Created, dir); dir = filepath.Dir(dir) {
		_ = os.Remove(dir)
		a.Created = slices.DeleteFunc(a.Created, func(p string) bool { return p == dir })
	}
	return nil
}

func removeIfEmptyObject(path string) error {
	if filepath.Ext(path) == ".yaml" {
		return removeIfBlank(path)
	}
	o, err := readObject(path)
	if err != nil || len(o) > 0 {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s that init created: %w", path, err)
	}
	return nil
}

func restoreOriginal(path, backup string) error {
	original, err := os.ReadFile(backup)
	if err != nil {
		return nil
	}
	current, err := os.ReadFile(path)
	if err != nil || bytes.Equal(original, current) {
		return nil
	}
	var a, b bytes.Buffer
	if json.Compact(&a, original) != nil || json.Compact(&b, current) != nil || !bytes.Equal(a.Bytes(), b.Bytes()) {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	return fsutil.WriteFileAtomic(path, original, info.Mode().Perm())
}

func installedAgents(cfg config.Config) []agentSpec {
	var out []agentSpec
	for _, a := range agents {
		if _, ok := cfg.Agent(a.harness); ok && a.harness != harnessClaudeCode {
			out = append(out, a)
		}
	}
	return out
}

func (a agentSpec) removeUser(u ui, home string, cfg *config.Config) error {
	installed, ok := cfg.Agent(a.harness)
	if !ok || installed.UserHooks == nil {
		return nil
	}
	path := installed.UserHooks.Settings
	removed, err := a.removeHooks(path)
	if err != nil {
		return err
	}
	if slices.Contains(installed.Created, path) {
		err = dropCreated(&installed, path)
	} else if len(installed.UserHooks.Backups) > 0 {
		err = restoreOriginal(path, installed.UserHooks.Backups[0])
	}
	if err != nil {
		return err
	}
	if err := deleteBackups(backupDir(home), installed.UserHooks.Backups); err != nil {
		return err
	}
	if removed {
		u.ok("%s hooks removed from %s %s", a.label, path, u.muted("(backups deleted)"))
	}
	installed.UserHooks = nil
	cfg.SetAgent(installed)
	return nil
}

func uninstallAgents(cmd *cobra.Command, home string, cfg config.Config, names []string, yes bool) error {
	var specs []agentSpec
	for _, n := range names {
		a, err := agentNamed(strings.ToLower(strings.TrimSpace(n)))
		if err != nil {
			return err
		}
		if a.harness == harnessClaudeCode {
			return errors.New("--agent claude-code: the Claude Code hooks go with the repositories, run euthyne uninstall or euthyne uninstall --all")
		}
		if _, ok := cfg.Agent(a.harness); !ok {
			return fmt.Errorf("%s is not installed on this device", a.label)
		}
		specs = append(specs, a)
	}
	u := newUI(cmd.OutOrStdout())
	for _, a := range specs {
		for _, r := range cfg.Repos {
			if !a.userOnly() {
				u.println("Remove the Euthyne " + a.label + " hooks from " + a.repoSettings(r.Root))
			}
		}
		if h := a.userHooks(cfg); h != nil {
			u.println("Remove the Euthyne " + a.label + " hooks from " + h.Settings)
		}
		u.println("Stop recording " + a.label + " on this device")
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
	for _, a := range specs {
		for _, r := range cfg.Repos {
			removed, err := a.removeRepo(&cfg, r.Root)
			if err != nil {
				return err
			}
			if removed {
				u.ok("%s hooks removed from %s", a.label, r.Root)
			}
		}
		if err := a.removeUser(u, home, &cfg); err != nil {
			return err
		}
		cfg.DropAgent(a.harness)
		_ = os.Remove(seenPath(home, a.harness))
		u.ok("%s no longer recorded on this device", a.label)
	}
	return config.Save(home, cfg)
}
