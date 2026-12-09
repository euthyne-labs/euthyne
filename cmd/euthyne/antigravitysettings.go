package main

import (
	"crypto/rand"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/euthyne-labs/euthyne/internal/capture"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/spf13/cobra"
)

const (
	harnessAntigravity  = "antigravity"
	antigravityHookName = "euthyne"
)

const antigravityConsent = `Antigravity: Euthyne also records what Google Antigravity does in the same repositories, the same way as above:
  - Antigravity hook events: session start, tool calls (commands, file edits and reads, searches,
    MCP and subagent calls) and the end of each turn, with the same fields, hashes and git data
  - your Antigravity tool permission setting and allow, ask and deny rules, from its settings.json
  - tokens, read from the Antigravity transcript each hook names (Antigravity reports no cost)
The hooks run in the Antigravity CLI, app and IDE alike.`

var antigravityAgent = agentSpec{
	harness:    harnessAntigravity,
	marker:     harnessAntigravity,
	label:      "Antigravity",
	events:     []string{"SessionStart", "PostToolUse", "Stop"},
	toolEvents: map[string]bool{"PostToolUse": true},
	repoFile:   ".agents/hooks.json",
	backupName: "antigravity-hooks",
	consent:    antigravityConsent,
	eventArg:   true,
	userFile: func() (string, error) {
		paths, err := capture.DefaultAntigravityPaths("")
		if err != nil {
			return "", err
		}
		return paths.UserHooks(), nil
	},
	preview:    antigravityPreview,
	addTo:      addAntigravityHooks,
	removeFrom: removeAntigravityHooks,
}

func antigravityPreview(root string) (string, error) {
	paths, err := capture.DefaultAntigravityPaths(root)
	if err != nil {
		return "", err
	}
	c, err := paths.Capture()
	if err != nil {
		return "", err
	}
	mode := c.DefaultMode
	if mode == "" {
		mode = "not set in " + paths.Settings()
	}
	return fmt.Sprintf("tool permission %s · %d allow · %d ask · %d deny · rules kept as text, checks read unknown", mode, len(c.Allow), len(c.Ask), len(c.Deny)), nil
}

func addAntigravityHooks(a agentSpec, path string, file *object, command string) (bool, error) {
	ours := object{}
	if raw, ok := file.get(antigravityHookName); ok {
		var err error
		if ours, err = parseObject(raw); err != nil {
			return false, fmt.Errorf("%s: %s is not an object: %w", path, antigravityHookName, err)
		}
	}
	changed := false
	for _, event := range a.events {
		if a.antigravityHas(*file, event) {
			continue
		}
		var handlers []jsontext.Value
		if raw, ok := ours.get(event); ok {
			var err error
			if handlers, err = arrayValues(raw); err != nil {
				return false, fmt.Errorf("%s: %s.%s is not an array: %w", path, antigravityHookName, event, err)
			}
		}
		var handler any = a.entry(event, command)
		if a.toolEvents[event] {
			handler = map[string]any{"matcher": "*", "hooks": []any{handler}}
		}
		raw, err := json.Marshal(handler)
		if err != nil {
			return false, fmt.Errorf("encode hook: %w", err)
		}
		ours.set(event, joinArray(append(handlers, raw)))
		changed = true
	}
	if !changed {
		return false, nil
	}
	raw, err := ours.compact()
	if err != nil {
		return false, err
	}
	file.set(antigravityHookName, raw)
	return true, nil
}

func (a agentSpec) antigravityHas(file object, event string) bool {
	for _, m := range file {
		hook, err := parseObject(m.value)
		if err != nil {
			continue
		}
		raw, ok := hook.get(event)
		if !ok {
			continue
		}
		handlers, err := arrayValues(raw)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(handlers, a.antigravityHandler) || a.hasHook(handlers) {
			return true
		}
	}
	return false
}

func (a agentSpec) antigravityHandler(v jsontext.Value) bool {
	var h struct {
		Command string `json:"command"`
	}
	return json.Unmarshal(v, &h) == nil && a.isHook(h.Command)
}

func removeAntigravityHooks(a agentSpec, path string, file *object) (bool, error) {
	changed := false
	for _, m := range slices.Clone(*file) {
		hook, err := parseObject(m.value)
		if err != nil {
			continue
		}
		hookChanged := false
		for _, e := range slices.Clone(hook) {
			handlers, err := arrayValues(e.value)
			if err != nil {
				continue
			}
			var keep []jsontext.Value
			for _, h := range handlers {
				if a.antigravityHandler(h) {
					hookChanged = true
					continue
				}
				next, removed, err := a.withoutHook(h)
				if err != nil {
					return false, fmt.Errorf("%s: %s.%s: %w", path, m.key, e.key, err)
				}
				hookChanged = hookChanged || removed
				if next != nil {
					keep = append(keep, next)
				}
			}
			if len(keep) == 0 {
				hook.remove(e.key)
			} else {
				hook.set(e.key, joinArray(keep))
			}
		}
		if !hookChanged {
			continue
		}
		changed = true
		if len(hook) == 0 {
			file.remove(m.key)
			continue
		}
		raw, err := hook.compact()
		if err != nil {
			return false, err
		}
		file.set(m.key, raw)
	}
	return changed, nil
}

func recordAntigravityHook(cmd *cobra.Command, g *globals, home string, trusted config.Config, event string) error {
	store, err := g.keyStore()
	if err != nil {
		return err
	}
	paths, err := capture.DefaultAntigravityPaths("")
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), capture.MaxPayloadBytes+1))
	if err != nil {
		return fmt.Errorf("read hook payload: %w", err)
	}
	wd, _ := os.Getwd()
	rec, err := capture.Record(cmd.Context(), capture.Config{
		Home:        home,
		Keys:        store,
		Trusted:     trusted,
		Harness:     capture.HarnessAntigravity,
		Antigravity: paths,
		Event:       event,
		HookDir:     wd,
		Now:         time.Now,
		Random:      rand.Reader,
	}, raw)
	if errors.Is(err, capture.ErrNoConsent) || errors.Is(err, capture.ErrNotEnrolled) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.Malformed != "" {
		noteMalformed(home, rec)
	}
	markSeen(home, harnessAntigravity)
	return afterRecord(home, g, trusted)
}
