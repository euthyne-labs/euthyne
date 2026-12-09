package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

const (
	fileName       = "config.json"
	ConsentVersion = "2026-10-12"
	ConsentCLI     = "cli"
)

var (
	ErrNotInitialized = errors.New("euthyne is not initialized on this machine: run euthyne init in the repository")
	orgPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	humanPattern      = regexp.MustCompile(`^[a-z]+:[A-Za-z0-9._-]{1,64}$`)
	agentPattern      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	scpRemote         = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)
)

type Config struct {
	Org     string   `json:"org"`
	Human   string   `json:"human,omitempty"`
	Server  string   `json:"server,omitempty"`
	Device  string   `json:"device,omitempty"`
	Repos   []Repo   `json:"repos"`
	Consent *Consent `json:"consent,omitempty"`
	OTel    *OTel    `json:"otel,omitempty"`
	LogKey  string   `json:"log_key,omitempty"`

	RemotePatterns []string   `json:"remote_patterns,omitempty"`
	UserHooks      *UserHooks `json:"user_hooks,omitempty"`
	Agents         []Agent    `json:"agents,omitempty"`
}

type Agent struct {
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	AcceptedAt string     `json:"accepted_at,omitempty"`
	UserHooks  *UserHooks `json:"user_hooks,omitempty"`
	Created    []string   `json:"created,omitempty"`
	Excludes   []string   `json:"excludes,omitempty"`
}

type UserHooks struct {
	Settings string   `json:"settings"`
	Backups  []string `json:"backups,omitempty"`
}

type Consent struct {
	Org        string `json:"org"`
	Version    string `json:"version"`
	Surface    string `json:"surface"`
	AcceptedAt string `json:"accepted_at"`
}

type OTel struct {
	Port        int      `json:"port"`
	Settings    string   `json:"settings,omitempty"`
	Added       []string `json:"added,omitempty"`
	CreatedEnv  bool     `json:"created_env,omitempty"`
	CreatedFile bool     `json:"created_file,omitempty"`
	Backups     []string `json:"backups,omitempty"`
}

func (c Config) Consented() bool {
	return c.Consent != nil && c.Consent.Org == c.Org && c.Consent.Version == ConsentVersion
}

type Repo struct {
	Root   string `json:"root"`
	Remote string `json:"remote,omitempty"`
}

func Load(home string) (Config, error) {
	path := filepath.Join(home, fileName)
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Config{}, ErrNotInitialized
	}
	if err != nil {
		return Config{}, fmt.Errorf("stat config %s: %w", path, err)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return Config{}, fmt.Errorf("config %s is writable by others (mode %v)", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return Config{}, fmt.Errorf("decode config %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return c, nil
}

func Save(home string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	if err := fsutil.EnsurePrivateDir(home); err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filepath.Join(home, fileName), append(raw, '\n'), 0o600)
}

func (c Config) Validate() error {
	if !orgPattern.MatchString(c.Org) {
		return errors.New("org must be 1-128 characters of letters, digits, dot, underscore or hyphen")
	}
	if c.Human != "" && !humanPattern.MatchString(c.Human) {
		return errors.New("human must look like euthyne:usr_01K9...")
	}
	if c.Server != "" {
		if err := CheckServer(c.Server); err != nil {
			return err
		}
	}
	for _, r := range c.Repos {
		if !filepath.IsAbs(r.Root) || filepath.Clean(r.Root) != r.Root {
			return errors.New("enrolled repository root must be a clean absolute path")
		}
	}
	if c.OTel != nil && (c.OTel.Port < 1 || c.OTel.Port > 65535) {
		return errors.New("otel port must be 1 to 65535")
	}
	for _, p := range c.RemotePatterns {
		if err := CheckRemotePattern(p); err != nil {
			return err
		}
	}
	if c.UserHooks != nil && !cleanAbs(c.UserHooks.Settings) {
		return errors.New("user settings path must be a clean absolute path")
	}
	seen := map[string]bool{}
	for _, a := range c.Agents {
		if !agentPattern.MatchString(a.Name) || seen[a.Name] {
			return fmt.Errorf("agent %q must be a unique lowercase harness name", a.Name)
		}
		seen[a.Name] = true
		if a.UserHooks != nil && !cleanAbs(a.UserHooks.Settings) {
			return fmt.Errorf("agent %s: hooks file path must be a clean absolute path", a.Name)
		}
		for _, p := range append(slices.Clone(a.Created), a.Excludes...) {
			if !cleanAbs(p) {
				return fmt.Errorf("agent %s: created file and exclude paths must be clean absolute paths", a.Name)
			}
		}
	}
	return nil
}

func cleanAbs(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

func (c Config) Agent(name string) (Agent, bool) {
	for _, a := range c.Agents {
		if a.Name == name {
			return a, true
		}
	}
	return Agent{}, false
}

func (c Config) AgentAccepted(name string) bool {
	a, ok := c.Agent(name)
	return ok && a.Version == ConsentVersion && a.AcceptedAt != ""
}

func (c *Config) SetAgent(a Agent) {
	for i := range c.Agents {
		if c.Agents[i].Name == a.Name {
			c.Agents[i] = a
			return
		}
	}
	c.Agents = append(c.Agents, a)
}

func (c *Config) DropAgent(name string) {
	kept := c.Agents[:0]
	for _, a := range c.Agents {
		if a.Name != name {
			kept = append(kept, a)
		}
	}
	c.Agents = kept
	if len(c.Agents) == 0 {
		c.Agents = nil
	}
}

func CheckRemotePattern(p string) error {
	host, rest, ok := strings.Cut(p, "/")
	if !ok || host == "" || rest == "" || strings.ContainsAny(host, ":@*?[") || p != strings.ToLower(strings.TrimSpace(p)) {
		return fmt.Errorf("remote pattern %q must look like github.com/your-org/* (lowercase host and path, no scheme or user)", p)
	}
	if _, err := path.Match(p, ""); err != nil {
		return fmt.Errorf("remote pattern %q: %w", p, err)
	}
	return nil
}

func RemotePath(remote string) string {
	var host, p string
	switch {
	case strings.Contains(remote, "://"):
		u, err := url.Parse(remote)
		if err != nil || u.Scheme == "file" {
			return ""
		}
		host, p = u.Hostname(), u.Path
	default:
		m := scpRemote.FindStringSubmatch(remote)
		if m == nil {
			return ""
		}
		host, p = m[1], m[2]
	}
	p = strings.TrimSuffix(strings.Trim(p, "/"), ".git")
	if host == "" || p == "" {
		return ""
	}
	return strings.ToLower(host + "/" + p)
}

func (c Config) Covers(root, remote string) (Repo, bool) {
	if r, ok := c.RepoFor(root); ok {
		return r, true
	}
	name := RemotePath(remote)
	clean, err := SanitizeRemote(remote)
	if name == "" || err != nil {
		return Repo{}, false
	}
	for _, p := range c.RemotePatterns {
		if ok, _ := path.Match(p, name); ok {
			return Repo{Root: root, Remote: clean}, true
		}
	}
	return Repo{}, false
}

func (c Config) RepoFor(root string) (Repo, bool) {
	for _, r := range c.Repos {
		if r.Root == root {
			return r, true
		}
	}
	return Repo{}, false
}

func (c *Config) Enroll(r Repo) {
	for i := range c.Repos {
		if c.Repos[i].Root == r.Root {
			c.Repos[i] = r
			return
		}
	}
	c.Repos = append(c.Repos, r)
}

func SanitizeRemote(remote string) (string, error) {
	if !strings.Contains(remote, "://") {
		return remote, nil
	}
	u, err := url.Parse(remote)
	if err != nil {
		return "", errors.New("remote url does not parse")
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

func CheckServer(server string) error {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("server must be a URL with a host and no credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("server must use https, plain http is only allowed on loopback")
	}
	return errors.New("server must use https")
}
