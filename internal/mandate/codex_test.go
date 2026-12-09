package mandate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func writeText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func codexFixture(t *testing.T, trusted bool) CodexPaths {
	t.Helper()
	root := t.TempDir()
	p := CodexPaths{
		Home:       filepath.Join(root, "home"),
		CodexHome:  filepath.Join(root, "home", ".codex"),
		ManagedDir: filepath.Join(root, "managed"),
		ProjectDir: filepath.Join(root, "repo"),
	}
	trust := "untrusted"
	if trusted {
		trust = "trusted"
	}
	writeText(t, filepath.Join(p.CodexHome, "config.toml"), `model = "gpt-5.5-codex"
approval_policy = "on-request"
sandbox_mode = "workspace-write"
experimental_bearer_token = "`+secretMarker+`"

[sandbox_workspace_write]
writable_roots = ["/Users/dev/shared"]
network_access = true

[shell_environment_policy]
set = { OPENAI_API_KEY = "`+secretMarker+`" }

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_TOKEN = "`+secretMarker+`" }

[mcp_servers.github.tools.search_issues]
approval_mode = "approve"

[mcp_servers.linear]
url = "https://mcp.linear.app/mcp?key=`+secretMarker+`"
bearer_token_env_var = "LINEAR_TOKEN"
enabled = false

[projects."`+p.ProjectDir+`"]
trust_level = "`+trust+`"
`)
	writeText(t, filepath.Join(p.ProjectDir, ".codex", "config.toml"), `approval_policy = "untrusted"

[mcp_servers.pg]
command = "pg-mcp"
args = ["--password", "`+secretMarker+`"]
`)
	writeText(t, filepath.Join(p.CodexHome, "rules", "default.rules"), `# keep pushes reviewed
prefix_rule(
    pattern = ["git", "push"],
    decision = "prompt",
    justification = "pushes leave the machine",
)
prefix_rule(pattern = ["rm", "-rf"], decision = "forbidden")
# prefix_rule(pattern = ["curl"], decision = "forbidden")
prefix_rule(pattern = ["npm", ["test", "run"]])
`)
	writeText(t, filepath.Join(p.ProjectDir, ".codex", "rules", "repo.rules"), `prefix_rule(pattern = ["make", "deploy"], decision = "forbidden")
`)
	writeText(t, filepath.Join(p.ManagedDir, "requirements.toml"), `allowed_approval_policies = ["untrusted", "on-request"]
`)
	return p
}

func TestCodexCaptureReadsConfigRulesAndMCP(t *testing.T) {
	p := codexFixture(t, true)
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultMode != "untrusted" {
		t.Fatalf("default mode %q, want the trusted project's approval policy", c.DefaultMode)
	}
	if !c.Sandbox.Enabled || c.Sandbox.Filesystem == nil || !slices.Equal(c.Sandbox.Filesystem.AllowWrite, []string{".", "/Users/dev/shared"}) {
		t.Fatalf("sandbox %+v", c.Sandbox)
	}
	if c.Sandbox.Network == nil || !slices.Equal(c.Sandbox.Network.AllowedDomains, []string{"*"}) {
		t.Fatalf("network %+v", c.Sandbox.Network)
	}
	if !slices.Equal(c.Allow, []string{"mcp__github__search_issues", `prefix_rule(pattern = ["npm", ["test", "run"]])`}) {
		t.Fatalf("allow %q", c.Allow)
	}
	if !slices.Equal(c.Ask, []string{`prefix_rule(pattern = ["git", "push"], decision = "prompt", justification = "pushes leave the machine")`}) {
		t.Fatalf("ask %q", c.Ask)
	}
	if !slices.Equal(c.Deny, []string{`prefix_rule(pattern = ["make", "deploy"], decision = "forbidden")`, `prefix_rule(pattern = ["rm", "-rf"], decision = "forbidden")`}) {
		t.Fatalf("deny %q", c.Deny)
	}
	names := []string{}
	for _, s := range c.MCPServers {
		names = append(names, s.Name+":"+s.Transport+":"+s.Source)
		if s.Name == "linear" && (s.Enabled == nil || *s.Enabled) {
			t.Fatal("a disabled MCP server is marked enabled")
		}
	}
	if !slices.Equal(names, []string{"pg:stdio:project", "github:stdio:user", "linear:http:user"}) {
		t.Fatalf("mcp servers %v", names)
	}
	ids := []string{}
	for _, s := range c.Sources {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"requirements", "user", "project", "policy:config.toml", "rules:project/repo.rules", "rules:user/default.rules"}) {
		t.Fatalf("sources %v", ids)
	}
	subject := buildSubject(ResolveInput{Harness: "codex", Paths: Paths{ProjectDir: p.ProjectDir}}, c, Mode{Raw: c.DefaultMode, Normalized: NormalizeMode(c.DefaultMode), Source: "settings"})
	raw, err := json.Marshal(subject)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secretMarker)) || bytes.Contains(raw, []byte("npx")) || bytes.Contains(raw, []byte("mcp.linear.app")) {
		t.Fatalf("a secret, command or URL reached the mandate subject: %s", raw)
	}
}

func TestCodexCaptureIgnoresAnUntrustedProject(t *testing.T) {
	p := codexFixture(t, false)
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultMode != "on-request" {
		t.Fatalf("default mode %q from an untrusted project", c.DefaultMode)
	}
	for _, s := range c.MCPServers {
		if s.Name == "pg" {
			t.Fatal("an untrusted project's MCP server reached the mandate")
		}
	}
	for _, r := range c.Deny {
		if bytes.Contains([]byte(r), []byte("make")) {
			t.Fatal("an untrusted project's rule reached the mandate")
		}
	}
	for _, s := range c.Sources {
		if s.ID == "project" || s.ID == "rules:project/repo.rules" {
			t.Fatalf("committed %s from an untrusted project", s.ID)
		}
	}
}

func TestCodexFullAccessAndGranularApproval(t *testing.T) {
	root := t.TempDir()
	p := CodexPaths{CodexHome: filepath.Join(root, ".codex")}
	writeText(t, filepath.Join(p.CodexHome, "config.toml"), `approval_policy = "never"
sandbox_mode = "danger-full-access"

[sandbox_workspace_write]
network_access = true
`)
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultMode != "never" || c.Sandbox.Enabled || c.Sandbox.Filesystem != nil || c.Sandbox.Network != nil {
		t.Fatalf("full access: mode %q sandbox %+v", c.DefaultMode, c.Sandbox)
	}
	writeText(t, filepath.Join(p.CodexHome, "config.toml"), `[approval_policy.granular]
sandbox_approval = true
rules = true
`)
	if c, err = p.Capture(); err != nil || c.DefaultMode != "granular" || !c.Sandbox.Enabled {
		t.Fatalf("granular approval: mode %q sandbox %+v %v", c.DefaultMode, c.Sandbox, err)
	}
	writeText(t, filepath.Join(p.CodexHome, "config.toml"), "this is = = not toml")
	c, err = p.Capture()
	if err != nil || c.DefaultMode != "" || len(c.Sources) != 2 || !c.Incomplete {
		t.Fatalf("broken config: %+v %v", c, err)
	}
}

func TestCodexWatchedIncludesRuleFiles(t *testing.T) {
	p := codexFixture(t, true)
	w := p.Watched()
	for _, want := range []string{filepath.Join(p.CodexHome, "config.toml"), filepath.Join(p.CodexHome, "rules"), filepath.Join(p.CodexHome, "rules", "default.rules"), filepath.Join(p.ProjectDir, ".codex", "rules", "repo.rules")} {
		if !slices.Contains(w, want) {
			t.Fatalf("watched %v lacks %s", w, want)
		}
	}
}

func TestCodexRulesParserStaysInsideItsSubset(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []prefixRule
		ok   bool
	}{
		{"decision text inside a pattern string", `prefix_rule(pattern = ["echo", "decision=\"allow\""], decision = "forbidden")`,
			[]prefixRule{{text: `prefix_rule(pattern = ["echo", "decision=\"allow\""], decision = "forbidden")`, list: listDenyIdx}}, true},
		{"decision text inside a justification", `prefix_rule(pattern = ["rm"], justification = "never set decision = 'allow' here")`,
			[]prefixRule{{text: `prefix_rule(pattern = ["rm"], justification = "never set decision = 'allow' here")`, list: listAllowIdx}}, true},
		{"hash inside a string", "prefix_rule(pattern = ['grep', '#todo'], decision = 'prompt') # trailing comment",
			[]prefixRule{{text: `prefix_rule(pattern = ["grep", "#todo"], decision = "prompt")`, list: listAskIdx}}, true},
		{"triple-quoted justification", "prefix_rule(\n  pattern = [\"curl\"],\n  decision = \"forbidden\",\n  justification = \"\"\"no \"network\" # here\n  ever\"\"\",\n)",
			[]prefixRule{{text: `prefix_rule(pattern = ["curl"], decision = "forbidden", justification = "no \"network\" # here\n  ever")`, list: listDenyIdx}}, true},
		{"missing decision defaults to allow", `prefix_rule(pattern = ["npm", ["test", "run"]])`,
			[]prefixRule{{text: `prefix_rule(pattern = ["npm", ["test", "run"]])`, list: listAllowIdx}}, true},
		{"commented-out rule", "# prefix_rule(pattern = [\"curl\"], decision = \"forbidden\")\n", nil, true},
		{"unknown decision", `prefix_rule(pattern = ["x"], decision = "maybe")`, nil, false},
		{"variable", "DENY = \"forbidden\"\nprefix_rule(pattern = [\"x\"], decision = DENY)", nil, false},
		{"other function", `host_executable(name = "git", paths = ["/usr/bin/git"])`, nil, false},
		{"positional argument", `prefix_rule(["git", "push"], decision = "prompt")`, nil, false},
		{"unknown keyword", `prefix_rule(pattern = ["git"], decision = "allow", when = "always")`, nil, false},
		{"string concatenation", `prefix_rule(pattern = ["git" + "x"])`, nil, false},
		{"no pattern", `prefix_rule(decision = "forbidden")`, nil, false},
		{"unbalanced", `prefix_rule(pattern = ["git"]`, nil, false},
		{"unterminated string", `prefix_rule(pattern = ["git])`, nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := prefixRules(c.src)
			if (err == nil) != c.ok || !slices.Equal(got, c.want) {
				t.Fatalf("prefixRules = %+v %v, want %+v ok=%v", got, err, c.want, c.ok)
			}
		})
	}
}

func TestCodexMandateIsMarkedIncomplete(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, p CodexPaths){
		"malformed rules file": func(t *testing.T, p CodexPaths) {
			writeText(t, filepath.Join(p.CodexHome, "rules", "a.rules"), `prefix_rule(pattern = ["ls"])`+"\n")
			writeText(t, filepath.Join(p.CodexHome, "rules", "b.rules"), `prefix_rule(pattern = ["rm"], decision = FORBID)`+"\n")
		},
		"more rules files than the cap": func(t *testing.T, p CodexPaths) {
			for i := range maxRuleFiles + 1 {
				writeText(t, filepath.Join(p.CodexHome, "rules", fmt.Sprintf("r%03d.rules", i)), fmt.Sprintf(`prefix_rule(pattern = ["cmd%03d"])`, i)+"\n")
			}
		},
		"broken config.toml": func(t *testing.T, p CodexPaths) {
			writeText(t, filepath.Join(p.CodexHome, "config.toml"), "approval_policy = = \"never\"\n")
		},
		"approval policy of an unknown type": func(t *testing.T, p CodexPaths) {
			writeText(t, filepath.Join(p.CodexHome, "config.toml"), "approval_policy = 3\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := CodexPaths{CodexHome: filepath.Join(t.TempDir(), ".codex")}
			setup(t, p)
			c, err := p.Capture()
			if err != nil || !c.Incomplete {
				t.Fatalf("incomplete = %v %v", c.Incomplete, err)
			}
			s := buildSubject(ResolveInput{Harness: "codex"}, c, Mode{Raw: "bypassPermissions", Normalized: "bypass", Source: "hook"})
			if s.Rules.Verbatim {
				t.Fatal("an incomplete mandate claims verbatim rules")
			}
			got := Evaluate(&s, ActionInput{Tool: "Bash", Input: map[string]any{"command": "ls"}, Mode: "bypassPermissions"})
			if got.Result != ResultUnknown || got.Reason != ReasonUndecidable {
				t.Fatalf("check under an incomplete mandate %+v", got)
			}
		})
	}
	p := CodexPaths{CodexHome: filepath.Join(t.TempDir(), ".codex"), ProjectDir: filepath.Join(t.TempDir(), "repo")}
	writeText(t, filepath.Join(p.ProjectDir, ".codex", "config.toml"), "not = = toml\n")
	writeText(t, filepath.Join(p.ProjectDir, ".codex", "rules", "x.rules"), "garbage(\n")
	if c, err := p.Capture(); err != nil || c.Incomplete {
		t.Fatalf("an untrusted project Codex never loads made the mandate incomplete: %v %v", c.Incomplete, err)
	}
}

func TestCodexRuleFilesReadInNameOrder(t *testing.T) {
	p := CodexPaths{CodexHome: filepath.Join(t.TempDir(), ".codex")}
	for _, n := range []string{"zz.rules", "aa.rules", "mm.rules"} {
		writeText(t, filepath.Join(p.CodexHome, "rules", n), `prefix_rule(pattern = ["`+strings.TrimSuffix(n, ".rules")+`"])`+"\n")
	}
	c, err := p.Capture()
	if err != nil || c.Incomplete {
		t.Fatal(err)
	}
	if !slices.Equal(c.Allow, []string{`prefix_rule(pattern = ["aa"])`, `prefix_rule(pattern = ["mm"])`, `prefix_rule(pattern = ["zz"])`}) {
		t.Fatalf("allow %q", c.Allow)
	}
	var ids []string
	for _, s := range c.Sources {
		ids = append(ids, s.ID)
	}
	if !slices.Equal(ids, []string{"policy:config.toml", "rules:user/aa.rules", "rules:user/mm.rules", "rules:user/zz.rules"}) {
		t.Fatalf("sources %v", ids)
	}
}

func writeRollout(t *testing.T, p CodexPaths, lines ...string) string {
	t.Helper()
	path := filepath.Join(p.CodexHome, "sessions", "2026", "10", "18", "rollout-2026-10-18T13-00-28-s1.jsonl")
	writeText(t, path, strings.Join(lines, "\n")+"\n")
	return path
}

func rolloutTurn(approval, sandbox string) string {
	return `{"timestamp":"2026-10-18T11:00:29.441Z","type":"turn_context","payload":{"turn_id":"t","cwd":"/repo","approval_policy":"` + approval + `","sandbox_policy":{"type":"` + sandbox + `","network_access":false},"model":"gpt-5.2-codex"}}`
}

func filler(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = `{"timestamp":"2026-10-18T11:00:30.000Z","type":"response_item","payload":{"type":"function_call_output","output":"` + strings.Repeat("x", 1000) + `"}}`
	}
	return out
}

func codexPolicy(t *testing.T, lines ...string) (Captured, CodexPaths) {
	t.Helper()
	p := CodexPaths{CodexHome: filepath.Join(t.TempDir(), ".codex")}
	writeText(t, filepath.Join(p.CodexHome, "config.toml"), "approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n")
	if lines != nil {
		p.Transcript = writeRollout(t, p, lines...)
	}
	c, err := p.Capture()
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

func policySource(t *testing.T, c Captured) SourceRead {
	t.Helper()
	for _, s := range c.Sources {
		if strings.HasPrefix(s.ID, "policy:") {
			return s
		}
	}
	t.Fatalf("no policy origin in %v", c.Sources)
	return SourceRead{}
}

func TestCodexPolicyComesFromTheLatestTurnContext(t *testing.T) {
	c, p := codexPolicy(t, append([]string{rolloutTurn("on-request", "workspace-write")}, append(filler(3), rolloutTurn("never", "danger-full-access"))...)...)
	if c.Incomplete || c.DefaultMode != "never" || c.Sandbox.Enabled {
		t.Fatalf("mid-session change: mode %q sandbox %+v incomplete %v", c.DefaultMode, c.Sandbox, c.Incomplete)
	}
	src := policySource(t, c)
	raw, _ := os.ReadFile(p.Transcript)
	var offset int
	if _, err := fmt.Sscanf(src.ID[strings.LastIndex(src.ID, "@")+1:], "%d", &offset); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(src.ID, "policy:sessions/2026/10/18/rollout-2026-10-18T13-00-28-s1.jsonl@") || !bytes.HasPrefix(raw[offset:], src.Raw) || string(src.Raw) != rolloutTurn("never", "danger-full-access") {
		t.Fatalf("policy origin %s does not point at the turn_context line", src.ID)
	}
}

func TestCodexTurnContextBeyondTheFirstWindow(t *testing.T) {
	c, _ := codexPolicy(t, append([]string{rolloutTurn("never", "read-only")}, filler(900)...)...)
	if c.Incomplete || c.DefaultMode != "never" || !c.Sandbox.Enabled || c.Sandbox.Filesystem != nil {
		t.Fatalf("turn_context 900 KB back: mode %q sandbox %+v incomplete %v", c.DefaultMode, c.Sandbox, c.Incomplete)
	}
	if src := policySource(t, c); !strings.Contains(src.ID, "@0") {
		t.Fatalf("origin %s", src.ID)
	}
}

func TestCodexNoTurnContextWithinTheCapIsIncomplete(t *testing.T) {
	c, _ := codexPolicy(t, append([]string{rolloutTurn("never", "danger-full-access")}, filler(rolloutScanLimit/1000+64)...)...)
	if !c.Incomplete || c.DefaultMode != "" || c.Sandbox.Enabled {
		t.Fatalf("no turn_context within the cap fell back: mode %q sandbox %+v incomplete %v", c.DefaultMode, c.Sandbox, c.Incomplete)
	}
	if src := policySource(t, c); src.ID != "policy:unknown" {
		t.Fatalf("origin %s", src.ID)
	}
	s := buildSubject(ResolveInput{Harness: "codex"}, c, Mode{Raw: "default", Normalized: "ask", Source: "hook"})
	if s.Rules.Verbatim || Evaluate(&s, ActionInput{Tool: "Bash", Input: map[string]any{"command": "ls"}, Mode: "bypassPermissions"}).Result != ResultUnknown {
		t.Fatal("an unknown policy did not make checks unknown")
	}
}

func TestCodexWithoutARolloutUsesConfigAndSaysSo(t *testing.T) {
	c, _ := codexPolicy(t)
	if c.Incomplete || c.DefaultMode != "on-request" || !c.Sandbox.Enabled {
		t.Fatalf("config.toml policy: mode %q sandbox %+v", c.DefaultMode, c.Sandbox)
	}
	if src := policySource(t, c); src.ID != "policy:config.toml" {
		t.Fatalf("origin %s", src.ID)
	}
	p := CodexPaths{CodexHome: filepath.Join(t.TempDir(), ".codex"), Transcript: "/elsewhere/rollout.jsonl"}
	if c, _ := p.Capture(); !c.Incomplete {
		t.Fatal("a rollout outside the Codex home fell back to config.toml")
	}
}
