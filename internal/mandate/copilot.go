package mandate

import (
	"fmt"
	"os"
	"path/filepath"
)

const CopilotSettingsPrefix = "urn:euthyne:settings:copilot:"

type CopilotPaths struct {
	Home        string
	CopilotHome string
	ProjectDir  string
}

func DefaultCopilotPaths(projectDir string) (CopilotPaths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return CopilotPaths{}, fmt.Errorf("locate home directory: %w", err)
	}
	p := CopilotPaths{Home: home, CopilotHome: filepath.Join(home, ".copilot"), ProjectDir: projectDir}
	if dir := os.Getenv("COPILOT_HOME"); dir != "" && filepath.IsAbs(dir) {
		p.CopilotHome = filepath.Clean(dir)
	}
	return p, nil
}

func (p CopilotPaths) UserHooks() string {
	return filepath.Join(p.CopilotHome, "hooks", "euthyne.json")
}

func (p CopilotPaths) Prefix() string { return CopilotSettingsPrefix }

func (p CopilotPaths) Project() string { return p.ProjectDir }

func (p CopilotPaths) settingsFiles() []source {
	var out []source
	// Copilot keeps folder trust in an undocumented part of config.json, so project settings never reach the mandate.
	if p.CopilotHome != "" {
		out = append(out, source{scope: ScopeUser, id: "user", path: filepath.Join(p.CopilotHome, "settings.json")})
	}
	return out
}

func (p CopilotPaths) Watched() []string {
	var out []string
	for _, s := range p.settingsFiles() {
		out = append(out, s.path)
	}
	return out
}

func (p CopilotPaths) Capture() (Captured, error) {
	layers, err := readLayers(p.settingsFiles())
	if err != nil {
		return Captured{}, err
	}
	c := Captured{Incomplete: true}
	for _, l := range layers {
		c.Sources = append(c.Sources, SourceRead{ID: l.ID, Raw: l.Raw})
	}
	return c, nil
}
