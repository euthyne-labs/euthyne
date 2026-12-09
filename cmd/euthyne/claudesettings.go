package main

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/euthyne-labs/euthyne/internal/fsutil"
)

const (
	hookArgs    = "hook " + harnessClaudeCode
	hookCommand = "euthyne " + hookArgs
)

var (
	shellSafe      = regexp.MustCompile(`^[A-Za-z0-9/._+@%:,=-]+$`)
	hookEvents     = []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionDenied", "SubagentStart", "SubagentStop", "Stop", "SessionEnd"}
	toolHookEvents = map[string]bool{"PreToolUse": true, "PostToolUse": true, "PostToolUseFailure": true, "PermissionDenied": true}
)

type member struct {
	key   string
	value jsontext.Value
}

type object []member

func readObject(path string) (object, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(bytes.TrimSpace(raw)) == 0) {
		return object{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	o, err := parseObject(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not a JSON object, fix or move it first", path)
	}
	return o, nil
}

func parseObject(raw []byte) (object, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	if tok.Kind() != '{' {
		return nil, errors.New("top level is not an object")
	}
	o := object{}
	for dec.PeekKind() != '}' {
		k, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		key := k.String()
		v, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		o = append(o, member{key: key, value: v.Clone()})
	}
	return o, nil
}

func (o object) get(key string) (jsontext.Value, bool) {
	for _, m := range o {
		if m.key == key {
			return m.value, true
		}
	}
	return nil, false
}

func (o *object) set(key string, v jsontext.Value) {
	for i := range *o {
		if (*o)[i].key == key {
			(*o)[i].value = v
			return
		}
	}
	*o = append(*o, member{key: key, value: v})
}

func (o object) compact() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			buf.WriteByte(',')
		}
		k, err := jsontext.AppendQuote(nil, m.key)
		if err != nil {
			return nil, err
		}
		buf.Write(k)
		buf.WriteByte(':')
		buf.Write(m.value)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func writeObject(path string, o object) error {
	return writeObjectMode(path, o, 0o644)
}

func writeObjectMode(path string, o object, newPerm os.FileMode) error {
	compact, err := o.compact()
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", "  "); err != nil {
		return fmt.Errorf("format %s: %w", path, err)
	}
	out.WriteByte('\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	perm := newPerm
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	return fsutil.WriteFileAtomic(path, out.Bytes(), perm)
}

func currentHookCommand() string {
	return claudeAgent.currentCommand()
}

func hookCommandFor(exe string, lookPath func(string) (string, error)) string {
	return claudeAgent.commandFor(exe, lookPath)
}

func (a agentSpec) currentCommand() string {
	exe, err := os.Executable()
	if err != nil {
		return a.defaultCommand()
	}
	return a.commandFor(exe, exec.LookPath)
}

func (a agentSpec) commandFor(exe string, lookPath func(string) (string, error)) string {
	if filepath.Base(exe) != "euthyne" {
		return a.defaultCommand()
	}
	if found, err := lookPath("euthyne"); err == nil && sameFile(found, exe) {
		if a.absolute && filepath.IsAbs(found) {
			return shellQuote(found) + " " + a.hookArgs()
		}
		return a.defaultCommand()
	}
	return shellQuote(exe) + " " + a.hookArgs()
}

func sameFile(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	return err == nil && os.SameFile(ia, ib)
}

func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isEuthyneHook(command string) bool {
	return claudeAgent.isHook(command)
}

func (a agentSpec) isHook(command string) bool {
	program, _, ok := strings.Cut(command, " hook "+a.marker)
	program = strings.TrimSuffix(strings.TrimSpace(program), "'")
	return ok && (program == "euthyne" || strings.HasSuffix(program, "/euthyne") || strings.HasSuffix(program, " euthyne"))
}

func installHooks(path, command string) (bool, error) {
	return claudeAgent.installHooks(path, command)
}

func (a agentSpec) installHooks(path, command string) (bool, error) {
	if a.plugin {
		return a.installPlugin(path, command)
	}
	if a.yaml {
		changed, _, err := a.installYAMLHooks(path, command, "", time.Time{})
		return changed, err
	}
	settings, err := readObject(path)
	if err != nil {
		return false, err
	}
	changed, err := a.addHooks(path, &settings, command)
	if err != nil || !changed {
		return false, err
	}
	return true, writeObject(path, settings)
}

func installUserHooks(path, command, backups string, now time.Time) (bool, string, bool, error) {
	return claudeAgent.installUserHooks(path, command, backups, now)
}

func (a agentSpec) installUserHooks(path, command, backups string, now time.Time) (bool, string, bool, error) {
	if a.plugin {
		changed, err := a.installPlugin(path, command)
		return changed, "", false, err
	}
	if a.yaml {
		changed, backup, err := a.installYAMLHooks(path, command, backups, now)
		return changed, backup, false, err
	}
	settings, err := readObject(path)
	if err != nil {
		return false, "", false, err
	}
	changed, err := a.addHooks(path, &settings, command)
	if err != nil || !changed {
		return false, "", false, err
	}
	original, err := readUserSettings(path)
	if err != nil {
		return false, "", false, err
	}
	original.name = a.backupName
	backup, err := original.backup(backups, now)
	if err != nil {
		return false, "", false, err
	}
	var canonical bytes.Buffer
	reformatted := original.existed && (json.Indent(&canonical, original.raw, "", "  ") != nil || !bytes.Equal(bytes.TrimRight(canonical.Bytes(), "\n"), bytes.TrimRight(original.raw, "\n")))
	return true, backup, reformatted, writeObjectMode(path, settings, 0o600)
}

func settingsTarget(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, nil
	}
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", path, err)
	}
	return resolved, nil
}

func (a agentSpec) addHooks(path string, settings *object, command string) (bool, error) {
	if a.addTo != nil {
		return a.addTo(a, path, settings, command)
	}
	var err error
	hooks := object{}
	if raw, ok := settings.get("hooks"); ok {
		if hooks, err = parseObject(raw); err != nil {
			return false, fmt.Errorf("%s: hooks is not an object: %w", path, err)
		}
	}
	changed := false
	for _, event := range a.events {
		var groups []jsontext.Value
		if raw, ok := hooks.get(event); ok {
			if groups, err = arrayValues(raw); err != nil {
				return false, fmt.Errorf("%s: hooks.%s is not an array: %w", path, event, err)
			}
		}
		if a.hasHook(groups) {
			continue
		}
		var group any = a.entry(event, command)
		if !a.flat {
			nested := map[string]any{"hooks": []any{group}}
			if a.toolEvents[event] {
				nested["matcher"] = "*"
			}
			group = nested
		}
		raw, err := json.Marshal(group)
		if err != nil {
			return false, fmt.Errorf("encode hook: %w", err)
		}
		groups = append(groups, raw)
		hooks.set(event, joinArray(groups))
		changed = true
	}
	if !changed {
		return false, nil
	}
	raw, err := hooks.compact()
	if err != nil {
		return false, err
	}
	if _, ok := settings.get("version"); a.flat && !a.cascade && !ok {
		settings.set("version", jsontext.Value("1"))
	}
	settings.set("hooks", raw)
	return true, nil
}

func hasEuthyneHook(groups []jsontext.Value) bool {
	return claudeAgent.hasHook(groups)
}

func (a agentSpec) hasHook(groups []jsontext.Value) bool {
	for _, g := range groups {
		var group struct {
			Command string `json:"command"`
			Hooks   []struct {
				Command string `json:"command"`
			} `json:"hooks"`
		}
		if json.Unmarshal(g, &group) != nil {
			continue
		}
		if a.flat && a.isHook(group.Command) {
			return true
		}
		for _, h := range group.Hooks {
			if a.isHook(h.Command) {
				return true
			}
		}
	}
	return false
}

func arrayValues(raw jsontext.Value) ([]jsontext.Value, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	if tok.Kind() != '[' {
		return nil, errors.New("not an array")
	}
	var out []jsontext.Value
	for dec.PeekKind() != ']' {
		v, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		out = append(out, v.Clone())
	}
	return out, nil
}

func joinArray(values []jsontext.Value) jsontext.Value {
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, v := range values {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(v)
	}
	buf.WriteByte(']')
	return buf.Bytes()
}

func (o *object) remove(key string) {
	*o = slices.DeleteFunc(*o, func(m member) bool { return m.key == key })
}

func removeHooks(path string) (bool, error) {
	return claudeAgent.removeHooks(path)
}

func (a agentSpec) removeHooks(path string) (bool, error) {
	if a.plugin {
		return a.removePlugin(path)
	}
	if a.yaml {
		return a.uninstallYAMLHooks(path)
	}
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	settings, err := readObject(path)
	if err != nil {
		return false, err
	}
	if a.removeFrom != nil {
		removed, err := a.removeFrom(a, path, &settings)
		if err != nil || !removed {
			return false, err
		}
		return true, writeObject(path, settings)
	}
	raw, ok := settings.get("hooks")
	if !ok {
		return false, nil
	}
	hooks, err := parseObject(raw)
	if err != nil {
		return false, fmt.Errorf("%s: hooks is not an object: %w", path, err)
	}
	changed := false
	for _, m := range slices.Clone(hooks) {
		groups, err := arrayValues(m.value)
		if err != nil {
			continue
		}
		var keep []jsontext.Value
		for _, g := range groups {
			next, removed, err := a.withoutHook(g)
			if err != nil {
				return false, fmt.Errorf("%s: hooks.%s: %w", path, m.key, err)
			}
			changed = changed || removed
			if next != nil {
				keep = append(keep, next)
			}
		}
		if len(keep) == 0 {
			hooks.remove(m.key)
		} else {
			hooks.set(m.key, joinArray(keep))
		}
	}
	if !changed {
		return false, nil
	}
	if len(hooks) == 0 {
		settings.remove("hooks")
		if v, ok := settings.get("version"); a.flat && !a.cascade && ok && len(settings) == 1 && string(v) == "1" {
			settings.remove("version")
		}
	} else {
		raw, err := hooks.compact()
		if err != nil {
			return false, err
		}
		settings.set("hooks", raw)
	}
	return true, writeObject(path, settings)
}

func (a agentSpec) withoutHook(group jsontext.Value) (jsontext.Value, bool, error) {
	if a.flat {
		var h struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(group, &h) == nil && a.isHook(h.Command) {
			return nil, true, nil
		}
		return group, false, nil
	}
	o, err := parseObject(group)
	if err != nil {
		return group, false, nil
	}
	raw, ok := o.get("hooks")
	if !ok {
		return group, false, nil
	}
	entries, err := arrayValues(raw)
	if err != nil {
		return group, false, nil
	}
	var keep []jsontext.Value
	for _, e := range entries {
		var h struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(e, &h) == nil && a.isHook(h.Command) {
			continue
		}
		keep = append(keep, e)
	}
	if len(keep) == len(entries) {
		return group, false, nil
	}
	if len(keep) == 0 {
		return nil, true, nil
	}
	o.set("hooks", joinArray(keep))
	out, err := o.compact()
	return out, true, err
}

func unexcludeFromGit(path, pattern string) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	kept := slices.DeleteFunc(slices.Clone(lines), func(l string) bool { return strings.TrimSpace(l) == pattern })
	if len(kept) == len(lines) {
		return nil
	}
	return fsutil.WriteFileAtomic(path, []byte(strings.Join(kept, "")), 0o644)
}

func excludeFromGit(path, pattern string) error {
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == pattern {
			return nil
		}
	}
	if len(raw) > 0 && !bytes.HasSuffix(raw, []byte("\n")) {
		raw = append(raw, '\n')
	}
	raw = append(raw, []byte(pattern+"\n")...)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	return fsutil.WriteFileAtomic(path, raw, 0o644)
}
