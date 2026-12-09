package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

const (
	AntigravitySettingsPrefix = "urn:euthyne:settings:antigravity:"
	antigravityCLIDir         = "antigravity-cli"
	antigravitySettingsMax    = 16 << 20
	antigravityRuleMax        = 4096
	antigravityModeMax        = 32
)

var antigravityAppDirs = []string{"antigravity", antigravityCLIDir, "antigravity-ide"}

type AntigravityPaths struct {
	Home       string
	GeminiDir  string
	AppDir     string
	ProjectDir string
}

func DefaultAntigravityPaths(projectDir string) (AntigravityPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return AntigravityPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	return AntigravityPaths{Home: home, GeminiDir: filepath.Join(home, ".gemini"), ProjectDir: projectDir}, nil
}

func (p AntigravityPaths) UserHooks() string {
	return filepath.Join(p.GeminiDir, "config", "hooks.json")
}

func (p AntigravityPaths) Prefix() string { return AntigravitySettingsPrefix }

func (p AntigravityPaths) Project() string { return p.ProjectDir }

func (p AntigravityPaths) app() string {
	if slices.Contains(antigravityAppDirs, p.AppDir) {
		return p.AppDir
	}
	return antigravityCLIDir
}

func (p AntigravityPaths) Settings() string {
	if p.GeminiDir == "" {
		return ""
	}
	return filepath.Join(p.GeminiDir, p.app(), "settings.json")
}

func (p AntigravityPaths) Watched() []string {
	if s := p.Settings(); s != "" {
		return []string{s}
	}
	return nil
}

type antigravitySettings struct {
	ToolPermission string `json:"toolPermission"`
	Permissions    *struct {
		Allow []string `json:"allow"`
		Ask   []string `json:"ask"`
		Deny  []string `json:"deny"`
	} `json:"permissions"`
}

func (p AntigravityPaths) Capture() (mandate.Captured, error) {
	// Antigravity rules are not in the evaluator's grammar: keeping them non-verbatim makes every check read unknown.
	c := mandate.Captured{Incomplete: true}
	path := p.Settings()
	if path == "" {
		return c, nil
	}
	raw, ok, err := readAntigravitySettings(path)
	if err != nil || !ok {
		return c, err
	}
	c.Sources = append(c.Sources, mandate.SourceRead{ID: p.app(), Raw: raw})
	var s antigravitySettings
	if json.Unmarshal(raw, &s) != nil {
		return c, nil
	}
	if s.ToolPermission != "" && plainText(s.ToolPermission, antigravityModeMax) {
		c.DefaultMode = s.ToolPermission
	}
	if s.Permissions != nil {
		c.Allow, c.Ask, c.Deny = antigravityRules(s.Permissions.Allow), antigravityRules(s.Permissions.Ask), antigravityRules(s.Permissions.Deny)
	}
	return c, nil
}

func antigravityRules(rules []string) []string {
	var out []string
	for _, r := range rules {
		if r != "" && plainText(r, antigravityRuleMax) && !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func readAntigravitySettings(path string) ([]byte, bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("stat settings source %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() > antigravitySettingsMax {
		return nil, false, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("read settings source %s: %w", path, err)
	}
	return raw, true, nil
}
