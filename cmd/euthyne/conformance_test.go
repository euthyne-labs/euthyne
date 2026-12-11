package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
	"github.com/euthyne-labs/euthyne/internal/spool"
	"github.com/euthyne-labs/euthyne/internal/verify"
)

var packageDir, _ = os.Getwd()

var conformanceDir = filepath.Join(packageDir, "testdata", "conformance")

type fixtureExpect struct {
	NoReceipt bool   `json:"no_receipt"`
	Why       string `json:"why"`
	Stdout    string `json:"stdout"`
	Decision  string `json:"decision"`
}

type trustCase struct {
	Fixture string            `json:"fixture"`
	Marker  string            `json:"marker"`
	Project map[string]string `json:"project"`
	Trusted map[string]string `json:"trusted"`
}

type claudeSkip struct {
	Fixture string         `json:"fixture"`
	Inject  map[string]any `json:"inject"`
	Log     string         `json:"log"`
}

type manifest struct {
	Fixtures   string                   `json:"fixtures"`
	EventArgs  map[string]string        `json:"event_args"`
	Expect     map[string]fixtureExpect `json:"expect"`
	Foreign    string                   `json:"foreign"`
	Siblings   map[string]string        `json:"siblings"`
	Trust      *trustCase               `json:"trust"`
	NoTrust    string                   `json:"no_trust"`
	ClaudeSkip *claudeSkip              `json:"claude_skip"`
	Policy     *policyCase              `json:"policy"`

	agent agentSpec
}

func loadManifest(t *testing.T, a agentSpec) manifest {
	t.Helper()
	dir := filepath.Join(conformanceDir, a.harness)
	raw, err := os.ReadFile(filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatalf("%s has no conformance manifest: add %s/agent.json and its fixtures (%v)", a.harness, dir, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	m := manifest{agent: a}
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("%s/agent.json: %v", dir, err)
	}
	if (m.Trust == nil) == (m.NoTrust == "") {
		t.Fatalf("%s/agent.json: set exactly one of trust (how project trust gates the mandate) or no_trust (why the agent has no gate)", dir)
	}
	if m.Foreign == "" && len(m.Siblings) == 0 {
		t.Fatalf("%s/agent.json: set foreign (a settings file holding someone else's hook) or siblings (files next to ours that must survive)", dir)
	}
	if m.Foreign != "" {
		if _, err := os.Stat(filepath.Join(dir, m.Foreign)); err != nil {
			t.Fatalf("%s/agent.json: %v", dir, err)
		}
	}
	m.Fixtures = filepath.Join(packageDir, m.Fixtures)
	files := m.fixtureFiles(t)
	if len(files) == 0 {
		t.Fatalf("%s/agent.json: no NN-*.json fixtures in %s", dir, m.Fixtures)
	}
	if a.eventArg {
		for _, f := range files {
			if m.EventArgs[f] == "" {
				t.Fatalf("%s/agent.json: %s needs an event_args entry, %s takes the event name as an argument", dir, f, a.harness)
			}
		}
	}
	return m
}

func (m manifest) foreignPath() string {
	return filepath.Join(conformanceDir, m.agent.harness, m.Foreign)
}

func (m manifest) fixtureFiles(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(m.Fixtures, "[0-9][0-9]-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	files := make([]string, len(paths))
	for i, p := range paths {
		files[i] = filepath.Base(p)
	}
	sort.Strings(files)
	return files
}

func (m manifest) fixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(m.Fixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (m manifest) firstEvent(t *testing.T) string {
	t.Helper()
	return m.EventArgs[m.fixtureFiles(t)[0]]
}

func decisionOf(harness, stdout string) (string, error) {
	if stdout == "" {
		return "", nil
	}
	strict := func(v any) error {
		dec := json.NewDecoder(strings.NewReader(stdout))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return fmt.Errorf("%s stdout is not its pre-tool contract: %w", harness, err)
		}
		return nil
	}
	var verdict, reason string
	switch harness {
	case harnessClaudeCode, harnessCodex:
		var out preToolOutput
		if err := strict(&out); err != nil {
			return "", err
		}
		if out.HookSpecificOutput.HookEventName != "PreToolUse" {
			return "", fmt.Errorf("%s decision lacks the event name: %s", harness, stdout)
		}
		verdict, reason = out.HookSpecificOutput.PermissionDecision, out.HookSpecificOutput.PermissionDecisionReason
	case harnessCursor:
		var out cursorDecision
		if err := strict(&out); err != nil {
			return "", err
		}
		if out.UserMessage != out.AgentMessage {
			return "", fmt.Errorf("cursor tells the user and the agent different things: %s", stdout)
		}
		verdict, reason = out.Permission, out.AgentMessage
	case harnessCopilot:
		var out copilotDecision
		if err := strict(&out); err != nil {
			return "", err
		}
		verdict, reason = out.PermissionDecision, out.PermissionDecisionReason
	case harnessGemini, harnessGrok, harnessHermes:
		var out reasonDecision
		if err := strict(&out); err != nil {
			return "", err
		}
		verdict, reason = out.Decision, out.Reason
		if harness == harnessHermes && verdict == "block" {
			verdict = "deny"
		}
	default:
		return "", fmt.Errorf("no decision encoding is defined for %s yet: teach decisionOf to read its stdout contract", harness)
	}
	switch {
	case reason == "":
		return "", fmt.Errorf("%s decision lacks a reason: %s", harness, stdout)
	case verdict == "deny", verdict == "ask" && denyContracts[harness].ask:
		return verdict, nil
	}
	return "", fmt.Errorf("%s cannot take decision %q", harness, verdict)
}

type sandbox struct {
	t      *testing.T
	agent  agentSpec
	srv    enrolServer
	user   string
	repo   string
	home   string
	global []string
	vars   *strings.Replacer
	rooted bool
}

func sandboxEnv(user string) map[string]string {
	return map[string]string{
		"HOME":                            user,
		"CODEX_HOME":                      filepath.Join(user, ".codex"),
		"COPILOT_HOME":                    filepath.Join(user, ".copilot"),
		"GROK_HOME":                       filepath.Join(user, ".grok"),
		"GEMINI_CLI_HOME":                 user,
		"HERMES_HOME":                     filepath.Join(user, ".hermes"),
		"XDG_CONFIG_HOME":                 filepath.Join(user, ".config"),
		"CLAUDE_CONFIG_DIR":               filepath.Join(user, ".claude"),
		"OPENCODE_CONFIG":                 "",
		"OPENCODE_CONFIG_DIR":             "",
		"OPENCODE_CONFIG_CONTENT":         "",
		"GROK_FOLDER_TRUST":               "",
		"GROK_HOOK_EVENT":                 "",
		"GEMINI_CLI_TRUST_WORKSPACE":      "",
		"GEMINI_CLI_TRUSTED_FOLDERS_PATH": "",
		"CLAUDE_PROJECT_DIR":              "",
	}
}

func newSandbox(t *testing.T, a agentSpec) *sandbox {
	t.Helper()
	return newSandboxOn(t, a, startFakeServer(t))
}

func newSandboxOn(t *testing.T, a agentSpec, srv enrolServer) *sandbox {
	t.Helper()
	user, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range sandboxEnv(user) {
		t.Setenv(k, v)
	}
	repo := newSliceRepo(t)
	home := t.TempDir()
	if a.harness == harnessClaudeCode {
		t.Setenv("CLAUDE_PROJECT_DIR", repo)
	}
	t.Chdir(repo)
	return &sandbox{
		t: t, agent: a, srv: srv, user: user, repo: repo, home: home,
		global: []string{"--home", home, "--keystore", keystoreFile, "--log-key", srv.logKey()},
		vars:   placeholders(repo, user),
	}
}

func placeholders(repo, user string) *strings.Replacer {
	return strings.NewReplacer(
		"${REPO}", repo,
		"${CODEX_HOME}", filepath.Join(user, ".codex"),
		"${COPILOT_HOME}", filepath.Join(user, ".copilot"),
		"${GROK_HOME}", filepath.Join(user, ".grok"),
		"${CURSOR_DIR}", filepath.Join(user, ".cursor"),
		"${GEMINI_DIR}", filepath.Join(user, ".gemini"),
		"${GEMINI}", filepath.Join(user, ".gemini"),
		"${CLAUDE_DIR}", filepath.Join(user, ".claude"),
	)
}

func (s *sandbox) render(text string) string { return s.vars.Replace(text) }

func (s *sandbox) place(path string) string {
	path = s.render(path)
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(s.repo, path)
}

func (s *sandbox) write(path, content string) {
	s.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sandbox) cli(args ...string) cliResult {
	s.t.Helper()
	return euthyne(s.t, "", append(args, s.global...)...)
}

func (s *sandbox) init(scope string, agents ...string) {
	s.t.Helper()
	args := []string{"init", "--yes", "--accept-recording", "--no-otel", "--hooks", scope}
	for _, a := range agents {
		args = append(args, "--agent", a)
	}
	if !s.rooted {
		args = append(args, "--server", s.srv.endpoint(), "--token", s.srv.token(s.t, ""))
		s.rooted = true
	}
	if res := s.cli(args...); res.code != 0 {
		s.t.Fatalf("init %v: exit %d\n%s%s", agents, res.code, res.stdout, res.stderr)
	}
}

func (s *sandbox) scope() string {
	if s.agent.userOnly() {
		return hooksUser
	}
	return hooksRepo
}

func (s *sandbox) uninstall() cliResult {
	s.t.Helper()
	if s.agent.harness == harnessClaudeCode {
		return s.cli("uninstall", "--yes")
	}
	return s.cli("uninstall", "--agent", s.agent.harness, "--yes")
}

type hookRun struct {
	cliResult
	leaked string
}

func (s *sandbox) hook(harness, event, payload string) hookRun {
	s.t.Helper()
	restore := captureStd(s.t)
	args := []string{"hook", harness}
	if event != "" {
		args = append(args, event)
	}
	res := euthyne(s.t, payload, append(args, s.global...)...)
	return hookRun{cliResult: res, leaked: restore()}
}

func captureStd(t *testing.T) func() string {
	t.Helper()
	dir := t.TempDir()
	out, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	errs, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	prevOut, prevErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, errs
	return func() string {
		os.Stdout, os.Stderr = prevOut, prevErr
		_ = out.Close()
		_ = errs.Close()
		a, _ := os.ReadFile(out.Name())
		b, _ := os.ReadFile(errs.Name())
		return string(a) + string(b)
	}
}

func (s *sandbox) pending() int {
	s.t.Helper()
	return len(s.receipts())
}

type spooled struct {
	verify.Receipt
	digest string
	path   string
}

func (s *sandbox) receipts() []spooled {
	s.t.Helper()
	entries, err := spool.Spool{Home: s.home}.Pending()
	if err != nil {
		s.t.Fatal(err)
	}
	var out []spooled
	for _, e := range entries {
		env, err := spool.ReadEnvelope(e.Path)
		if err != nil {
			s.t.Fatal(err)
		}
		r, err := verify.Envelope(env)
		if err != nil {
			s.t.Fatalf("%s does not verify offline: %v", e.Path, err)
		}
		if r.Statement.Predicate.Test {
			continue
		}
		out = append(out, spooled{Receipt: r, digest: r.Digest.String(), path: e.Path})
	}
	return out
}

func (s *sandbox) assertChains(recs []spooled) {
	s.t.Helper()
	sessions := map[string][]spooled{}
	for _, r := range recs {
		id := r.Statement.Predicate.Session.ID
		sessions[id] = append(sessions[id], r)
	}
	for session, chain := range sessions {
		slices.SortFunc(chain, func(a, b spooled) int {
			return cmp.Compare(a.Statement.Predicate.Session.Seq, b.Statement.Predicate.Session.Seq)
		})
		prev := ""
		for i, r := range chain {
			if link := r.Statement.Predicate.Session; link.Seq != uint64(i+1) || link.Prev != prev {
				s.t.Errorf("session %s: offline chain link %d of %d has seq %d prev %q, want seq %d prev %q", session, i+1, len(chain), link.Seq, link.Prev, i+1, prev)
				break
			}
			prev = r.digest
		}
	}
}

func (s *sandbox) assertQuiet(label string, r hookRun, wantStdout string) {
	s.t.Helper()
	if r.code != 0 {
		s.t.Errorf("%s: exit %d, a hook must always exit 0\n%s%s", label, r.code, r.stdout, r.stderr)
	}
	if r.stdout != wantStdout || r.stderr != "" || r.leaked != "" {
		s.t.Errorf("%s: wrote stdout %q stderr %q process output %q, want stdout %q and nothing else", label, r.stdout, r.stderr, r.leaked, wantStdout)
	}
}

func (s *sandbox) assertNoHookErrors() {
	s.t.Helper()
	if h := readHookErrors(s.home); h.Errors != 0 {
		log, _ := os.ReadFile(filepath.Join(s.home, hookLogName))
		s.t.Errorf("hook errors %+v\n%s", h, log)
	}
}

func (s *sandbox) hookLog() string {
	raw, _ := os.ReadFile(filepath.Join(s.home, hookLogName))
	return string(raw)
}

func readOrEmpty(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(raw)
}

func TestConformanceCoversEveryRegisteredAgent(t *testing.T) {
	var registered, adapters []string
	for _, a := range agents {
		registered = append(registered, a.harness)
	}
	adapters = capture.Harnesses()
	sort.Strings(registered)
	sort.Strings(adapters)
	if !slices.Equal(registered, adapters) {
		t.Fatalf("agents %v and capture adapters %v differ: register both", registered, adapters)
	}
	entries, err := os.ReadDir(conformanceDir)
	if err != nil {
		t.Fatal(err)
	}
	var manifests []string
	for _, e := range entries {
		if e.IsDir() {
			manifests = append(manifests, e.Name())
		}
	}
	if !slices.Equal(registered, manifests) {
		t.Fatalf("agents %v and conformance manifests %v differ: add or remove %s/<agent>/agent.json", registered, manifests, conformanceDir)
	}
}

func TestAdapterConformance(t *testing.T) {
	for _, a := range agents {
		m := loadManifest(t, a)
		t.Run(a.harness, func(t *testing.T) {
			t.Run("user hooks round trip", func(t *testing.T) { conformUserHooks(t, a, m) })
			t.Run("repo hooks round trip", func(t *testing.T) { conformRepoHooks(t, a, m) })
			t.Run("tracked hooks file refused", func(t *testing.T) { conformTrackedRefused(t, a, m) })
			t.Run("hook command", func(t *testing.T) { conformHookCommand(t, a, m) })
			t.Run("fixtures replay", func(t *testing.T) { conformReplay(t, a, m) })
			t.Run("gating", func(t *testing.T) { conformGating(t, a, m) })
			t.Run("claude hook skips", func(t *testing.T) { conformClaudeSkip(t, a, m) })
			t.Run("project trust", func(t *testing.T) { conformTrust(t, a, m) })
			t.Run("malformed payloads", func(t *testing.T) { conformMalformed(t, a, m) })
			t.Run("policy decisions", func(t *testing.T) { conformPolicy(t, a, m) })
		})
	}
}

func (s *sandbox) seed(m manifest, target string) (original string) {
	s.t.Helper()
	if m.Foreign != "" {
		raw, err := os.ReadFile(m.foreignPath())
		if err != nil {
			s.t.Fatal(err)
		}
		original = string(raw)
		s.write(target, original)
	}
	for name, content := range m.Siblings {
		s.write(filepath.Join(filepath.Dir(target), name), content)
	}
	return original
}

func (s *sandbox) assertHooked(m manifest, target, content string) {
	s.t.Helper()
	if !strings.Contains(content, " hook "+s.agent.marker) && !strings.Contains(content, "hook "+s.agent.marker) {
		s.t.Fatalf("%s holds no euthyne %s hook after init:\n%s", target, s.agent.harness, content)
	}
	if m.Foreign != "" && !strings.Contains(content, "foreign-hook") {
		s.t.Fatalf("%s lost the foreign hook:\n%s", target, content)
	}
}

func (s *sandbox) assertRestored(m manifest, target, original string) {
	s.t.Helper()
	if m.Foreign != "" {
		if got := readOrEmpty(s.t, target); got != original {
			s.t.Errorf("%s after uninstall:\n%s\nwant it byte-identical to:\n%s", target, got, original)
		}
	} else if _, err := os.Stat(target); !os.IsNotExist(err) {
		s.t.Errorf("%s that init created is still there: %v", target, err)
	}
	for name, content := range m.Siblings {
		if got := readOrEmpty(s.t, filepath.Join(filepath.Dir(target), name)); got != content {
			s.t.Errorf("%s changed:\n%s", name, got)
		}
	}
}

func conformUserHooks(t *testing.T, a agentSpec, m manifest) {
	s := newSandbox(t, a)
	target, err := a.userFile()
	if err != nil {
		t.Fatal(err)
	}
	original := s.seed(m, target)
	s.init(hooksUser, a.harness)
	first := readOrEmpty(t, target)
	s.assertHooked(m, target, first)
	s.init(hooksUser, a.harness)
	if again := readOrEmpty(t, target); again != first {
		t.Fatalf("a second init changed %s:\n%s\nwas:\n%s", target, again, first)
	}
	if res := s.uninstall(); res.code != 0 {
		t.Fatalf("uninstall: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	s.assertRestored(m, target, original)
	cfg, err := config.Load(s.home)
	if err != nil {
		t.Fatal(err)
	}
	if _, still := cfg.Agent(a.harness); still && a.harness != harnessClaudeCode {
		t.Errorf("%s is still recorded as installed after uninstall", a.harness)
	}
}

func conformRepoHooks(t *testing.T, a agentSpec, m manifest) {
	if a.userOnly() {
		t.Skipf("%s has no repository hooks file", a.harness)
	}
	s := newSandbox(t, a)
	target := a.repoSettings(s.repo)
	original := s.seed(m, target)
	s.init(hooksRepo, a.harness)
	first := readOrEmpty(t, target)
	s.assertHooked(m, target, first)
	exclude := filepath.Join(s.repo, ".git", "info", "exclude")
	if n := strings.Count(readOrEmpty(t, exclude), a.repoFile+"\n"); n != 1 {
		t.Fatalf("%s is git-ignored %d times, want once:\n%s", a.repoFile, n, readOrEmpty(t, exclude))
	}
	s.init(hooksRepo, a.harness)
	if again := readOrEmpty(t, target); again != first {
		t.Fatalf("a second init changed %s:\n%s\nwas:\n%s", target, again, first)
	}
	if n := strings.Count(readOrEmpty(t, exclude), a.repoFile+"\n"); n != 1 {
		t.Fatalf("a second init left %d exclude lines", n)
	}
	if res := s.uninstall(); res.code != 0 {
		t.Fatalf("uninstall: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	s.assertRestored(m, target, original)
	if strings.Contains(readOrEmpty(t, exclude), a.repoFile) {
		t.Errorf("exclude line for %s left after uninstall", a.repoFile)
	}
	if m.Foreign == "" && len(m.Siblings) == 0 {
		top := strings.Split(a.repoFile, "/")[0]
		if _, err := os.Stat(filepath.Join(s.repo, top)); !os.IsNotExist(err) {
			t.Errorf("the %s directory init created is still there: %v", top, err)
		}
	}
}

func conformTrackedRefused(t *testing.T, a agentSpec, m manifest) {
	if a.userOnly() || a.harness == harnessClaudeCode {
		t.Skipf("%s keeps its repository hooks out of the files a team shares", a.harness)
	}
	s := newSandbox(t, a)
	target := a.repoSettings(s.repo)
	if s.seed(m, target) == "" {
		s.write(target, "placeholder\n")
	}
	gitRun(t, s.repo, "add", "-f", ".")
	gitRun(t, s.repo, "commit", "-q", "-m", "track the hooks file")
	before := readOrEmpty(t, target)
	args := []string{"init", "--yes", "--accept-recording", "--no-otel", "--hooks", hooksRepo, "--agent", a.harness}
	res := s.cli(append(args, "--server", s.srv.endpoint(), "--token", s.srv.token(t, ""))...)
	if res.code == 0 {
		t.Fatalf("init wrote hooks into %s, a file the repository tracks:\n%s%s", target, res.stdout, res.stderr)
	}
	if after := readOrEmpty(t, target); after != before {
		t.Fatalf("init changed the tracked file before refusing:\n%s", after)
	}
}

func conformHookCommand(t *testing.T, a agentSpec, m manifest) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "local bin", "euthyne")
	other := filepath.Join(dir, "other", "euthyne")
	for _, p := range []string{exe, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	found := func(p string) func(string) (string, error) {
		return func(string) (string, error) { return p, nil }
	}
	missing := func(string) (string, error) { return "", os.ErrNotExist }
	absolute := shellQuote(exe) + " " + a.hookArgs()
	onPath := a.defaultCommand()
	if a.absolute {
		onPath = absolute
	}
	for name, c := range map[string]struct {
		exe  string
		look func(string) (string, error)
		want string
	}{
		"not on PATH":                   {exe, missing, absolute},
		"on PATH":                       {exe, found(exe), onPath},
		"another euthyne first on PATH": {exe, found(other), absolute},
		"a test or go run binary":       {filepath.Join(dir, "euthyne.test"), missing, a.defaultCommand()},
	} {
		if got := a.commandFor(c.exe, c.look); got != c.want {
			t.Errorf("%s: command %q, want %q", name, got, c.want)
		}
		if !a.isHook(c.want) {
			t.Errorf("%s: %q is not recognised as a euthyne hook", name, c.want)
		}
	}

	userFile, err := a.userFile()
	if err != nil {
		t.Fatal(err)
	}
	args := a.hookArgs()
	for i, command := range []string{
		a.defaultCommand(),
		absolute,
		"/home/dev/.local/bin/euthyne " + args,
		"'/Users/Jo Doe/.local/bin/euthyne' " + args,
		"'/tmp/it'\\''s/euthyne' " + args,
	} {
		target := filepath.Join(dir, "settings", fmt.Sprint(i), filepath.Base(userFile))
		s := &sandbox{t: t, agent: a}
		original := s.seed(m, target)
		count := func() int { return strings.Count(readOrEmpty(t, target), " hook "+a.marker) }
		if changed, err := a.installHooks(target, command); err != nil || !changed {
			t.Fatalf("%q: install: changed %v err %v", command, changed, err)
		}
		installed := count()
		if installed == 0 {
			t.Fatalf("%q: no hook written:\n%s", command, readOrEmpty(t, target))
		}
		if changed, err := a.installHooks(target, command); err != nil || changed {
			t.Fatalf("%q: a second install of the same command: changed %v err %v", command, changed, err)
		}
		if _, err := a.installHooks(target, a.defaultCommand()); err != nil || count() != installed {
			t.Fatalf("%q: an install over it: err %v count %d want %d\n%s", command, err, count(), installed, readOrEmpty(t, target))
		}
		if removed, err := a.removeHooks(target); err != nil || !removed || count() != 0 {
			t.Fatalf("%q: remove: removed %v err %v left %d\n%s", command, removed, err, count(), readOrEmpty(t, target))
		}
		if m.Foreign != "" {
			if got := readOrEmpty(t, target); got != original {
				t.Fatalf("%q: removal touched the foreign hooks:\n%s\nwant:\n%s", command, got, original)
			}
		} else if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("%q: the file euthyne wrote is still there: %v", command, err)
		}
		for _, other := range agents {
			if other.harness != a.harness && other.isHook(command+" "+m.firstEvent(t)) {
				t.Errorf("%q is claimed by %s too", command, other.harness)
			}
		}
	}
	for _, command := range []string{"other-tool notify", "noteuthyne " + args, "echo euthyne", "elsewhere " + args} {
		if a.isHook(command) {
			t.Errorf("%q passed as a euthyne hook", command)
		}
	}
}

func conformReplay(t *testing.T, a agentSpec, m manifest) {
	replayFixtures(t, newSandbox(t, a), a, m)
}

func replayFixtures(t *testing.T, s *sandbox, a agentSpec, m manifest) []spooled {
	s.init(s.scope(), a.harness)
	for _, f := range m.fixtureFiles(t) {
		exp := m.Expect[f]
		before := s.pending()
		run := s.hook(a.harness, m.EventArgs[f], s.render(m.fixture(t, f)))
		s.assertQuiet(f, run, exp.Stdout)
		decision, err := decisionOf(a.harness, run.stdout)
		if err != nil && exp.Decision != "" {
			t.Errorf("%s: %v", f, err)
		} else if decision != exp.Decision && exp.Decision != "" {
			t.Errorf("%s: decision %q, want %q", f, decision, exp.Decision)
		}
		want := 1
		if exp.NoReceipt {
			if exp.Why == "" {
				t.Errorf("%s: no_receipt needs a why", f)
			}
			want = 0
		}
		if got := s.pending() - before; got != want {
			t.Errorf("%s: %d receipts signed, want %d", f, got, want)
		}
	}
	s.assertNoHookErrors()
	if h := readHookErrors(s.home); h.Malformed != 0 {
		t.Errorf("documented fixtures were signed as malformed %+v\n%s", h, s.hookLog())
	}
	recs := s.receipts()
	for _, r := range recs {
		p := r.Statement.Predicate
		switch {
		case p.Harness.Name != a.harness:
			t.Errorf("receipt %s names harness %q", p.Event, p.Harness.Name)
		case p.Event == "" || p.Check == nil || p.Mandate == nil || p.Repo == nil || p.Model.ID == "":
			t.Errorf("receipt %s lacks event, check, mandate, repo or model: %+v", p.Event, p)
		case slices.Contains(p.Notes, receipt.NoteMalformed):
			t.Errorf("receipt %s was reduced as malformed", p.Event)
		}
	}
	s.assertChains(recs)
	return recs
}

func conformGating(t *testing.T, a agentSpec, m manifest) {
	f := m.fixtureFiles(t)[0]
	t.Run("not accepted", func(t *testing.T) {
		s := newSandbox(t, a)
		if a.harness != harnessClaudeCode {
			s.init(hooksRepo, harnessClaudeCode)
		}
		run := s.hook(a.harness, m.EventArgs[f], s.render(m.fixture(t, f)))
		s.assertQuiet("hook before the agent was accepted", run, "")
		if n := s.pending(); n != 0 {
			t.Errorf("%d receipts signed for an agent nobody accepted recording for", n)
		}
		s.assertNoHookErrors()
	})
	t.Run("outside every enrolled repository", func(t *testing.T) {
		s := newSandbox(t, a)
		s.init(s.scope(), a.harness)
		outside, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		s.vars = placeholders(outside, s.user)
		t.Chdir(outside)
		t.Setenv("CLAUDE_PROJECT_DIR", "")
		run := s.hook(a.harness, m.EventArgs[f], s.render(m.fixture(t, f)))
		s.assertQuiet("hook outside the enrolled repository", run, "")
		if n := s.pending(); n != 0 {
			t.Errorf("%d receipts signed outside every enrolled repository", n)
		}
		s.assertNoHookErrors()
	})
}

func conformClaudeSkip(t *testing.T, a agentSpec, m manifest) {
	if m.ClaudeSkip == nil {
		t.Skipf("no other agent runs %s hooks", a.harness)
	}
	s := newSandbox(t, a)
	s.init(hooksRepo, harnessClaudeCode)
	raw := s.render(m.fixture(t, m.ClaudeSkip.Fixture))
	if len(m.ClaudeSkip.Inject) > 0 {
		var fields map[string]any
		if err := json.Unmarshal([]byte(raw), &fields); err != nil {
			t.Fatal(err)
		}
		for k, v := range m.ClaudeSkip.Inject {
			fields[k] = v
		}
		patched, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(patched)
	}
	before := s.pending()
	s.assertQuiet("claude-code hook before the agent is accepted", s.hook(harnessClaudeCode, "", raw), "")
	if s.pending()-before != 1 {
		t.Fatalf("before %s is accepted its payload must still be recorded by the Claude Code hook", a.harness)
	}
	s.init(s.scope(), a.harness)
	before = s.pending()
	s.assertQuiet("claude-code hook once the agent is accepted", s.hook(harnessClaudeCode, "", raw), "")
	if s.pending() != before {
		t.Errorf("a %s payload was signed as Claude Code once %s records it itself", a.harness, a.harness)
	}
	if !strings.Contains(s.hookLog(), m.ClaudeSkip.Log) {
		t.Errorf("the skip left no %q line in hook.log:\n%s", m.ClaudeSkip.Log, s.hookLog())
	}
	s.assertNoHookErrors()
}

func (s *sandbox) mandateText(session string) string {
	s.t.Helper()
	cfg, err := config.Load(s.home)
	if err != nil {
		s.t.Fatal(err)
	}
	recs, err := mandate.Store{Home: s.home}.Session(cfg.Org, session)
	if err != nil || len(recs) == 0 {
		s.t.Fatalf("mandates of %s: %d %v", session, len(recs), err)
	}
	signed, err := mandate.Parse(recs[len(recs)-1].Credential)
	if err != nil {
		s.t.Fatal(err)
	}
	text, err := json.Marshal(signed.Credential)
	if err != nil {
		s.t.Fatal(err)
	}
	return string(text)
}

func conformTrust(t *testing.T, a agentSpec, m manifest) {
	if m.Trust == nil {
		t.Skipf("%s has no project trust gate: %s", a.harness, m.NoTrust)
	}
	tr := m.Trust
	s := newSandbox(t, a)
	s.init(hooksUser, a.harness)
	raw := s.render(m.fixture(t, tr.Fixture))
	record := func(label string) string {
		before := len(s.receipts())
		run := s.hook(a.harness, m.EventArgs[tr.Fixture], raw)
		s.assertQuiet(label, run, "")
		recs := s.receipts()
		if len(recs) != before+1 {
			t.Fatalf("%s: %d receipts, want %d", label, len(recs), before+1)
		}
		return s.mandateText(recs[len(recs)-1].Statement.Predicate.Session.ID)
	}
	record("baseline")
	for path, content := range tr.Project {
		s.write(s.place(path), s.render(content))
	}
	if text := record("untrusted project"); strings.Contains(text, tr.Marker) {
		t.Errorf("project settings reached the mandate while the project is untrusted:\n%s", text)
	}
	for path, content := range tr.Trusted {
		s.write(s.place(path), s.render(content))
	}
	if text := record("trusted project"); !strings.Contains(text, tr.Marker) {
		t.Errorf("project settings stayed out of the mandate after the project was trusted:\n%s", text)
	}
}

func conformMalformed(t *testing.T, a agentSpec, m manifest) {
	s := newSandbox(t, a)
	s.init(s.scope(), a.harness)
	event := m.firstEvent(t)
	oversized := `{"session_id":"` + strings.Repeat("a", 8) + `","x":"` + strings.Repeat("a", capture.MaxPayloadBytes) + `"}`
	for _, c := range []struct{ name, payload string }{
		{"not json", "nope"},
		{"empty", ""},
		{"empty object", "{}"},
		{"array", "[1,2]"},
		{"null", "null"},
		{"truncated", `{"session_id":"s1","hook_event_name":"Stop","cwd":`},
		{"wrong types", `{"session_id":5,"cwd":7,"hook_event_name":["x"],"tool_name":{}}`},
		{"invalid utf-8", "\xff\xfe{\"a\":1}"},
		{"oversized", oversized},
	} {
		before := len(s.receipts())
		run := s.hook(a.harness, event, c.payload)
		s.assertQuiet(c.name, run, "")
		recs := s.receipts()
		if len(recs) != before+1 {
			t.Errorf("%s: %d receipts signed, want one reduced receipt", c.name, len(recs)-before)
			continue
		}
		p := recs[len(recs)-1].Statement.Predicate
		if !slices.Contains(p.Notes, receipt.NoteMalformed) || p.Tool != nil || p.Check == nil || p.Check.Reason != receipt.NoteMalformed {
			t.Errorf("%s: receipt is not a reduced one: %+v", c.name, p)
		}
	}
	s.assertNoHookErrors()
	s.assertChains(s.receipts())
	if a.eventArg {
		before := s.pending()
		run := s.hook(a.harness, "", s.render(m.fixture(t, m.fixtureFiles(t)[0])))
		s.assertQuiet("missing event name", run, "")
		if s.pending() != before {
			t.Errorf("recorded without an event name")
		}
		if h := readHookErrors(s.home); h.Errors != 1 {
			t.Errorf("a hook without its event name must be counted as one error: %+v", h)
		}
	}
}
