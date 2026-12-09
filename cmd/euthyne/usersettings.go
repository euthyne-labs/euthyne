package main

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/fsutil"
	"github.com/euthyne-labs/euthyne/internal/otel"
)

const (
	otelPrompt = "Add usage telemetry to your user settings? This applies to all your Claude Code sessions. Euthyne only keeps usage for repos you enrolled."
	envKey     = "env"
)

var foreignOTelKeys = []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_PROTOCOL", "OTEL_EXPORTER_OTLP_HEADERS"}

func otelLines(port int, secret string) [][2]string {
	base := "http://" + otel.Addr(port)
	return [][2]string{
		{"CLAUDE_CODE_ENABLE_TELEMETRY", "1"},
		{"OTEL_LOGS_EXPORTER", "otlp"},
		{"OTEL_METRICS_EXPORTER", "otlp"},
		{"OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/json"},
		{"OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "http/json"},
		{"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", base + "/v1/logs"},
		{"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", base + "/v1/metrics"},
		{"OTEL_EXPORTER_OTLP_LOGS_HEADERS", otel.HeaderValue(secret)},
		{"OTEL_EXPORTER_OTLP_METRICS_HEADERS", otel.HeaderValue(secret)},
		{"OTEL_LOGS_EXPORT_INTERVAL", "2000"},
		{"OTEL_METRIC_EXPORT_INTERVAL", "10000"},
	}
}

type jsonMember struct {
	key        string
	start      int
	valueStart int
	valueEnd   int
}

type jsonObject struct {
	open, close int
	members     []jsonMember
}

func skipSpace(raw []byte, i int) int {
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\n' || raw[i] == '\r') {
		i++
	}
	return i
}

var errNotObject = errors.New("not a JSON object")

func scanObject(raw []byte, open int) (jsonObject, error) {
	if open >= len(raw) || raw[open] != '{' {
		return jsonObject{}, errNotObject
	}
	o := jsonObject{open: open}
	i := skipSpace(raw, open+1)
	for {
		if i >= len(raw) {
			return jsonObject{}, errNotObject
		}
		if raw[i] == '}' && len(o.members) == 0 {
			o.close = i
			return o, nil
		}
		dec := jsontext.NewDecoder(bytes.NewReader(raw[i:]))
		tok, err := dec.ReadToken()
		if err != nil || tok.Kind() != '"' {
			return jsonObject{}, errNotObject
		}
		m := jsonMember{key: tok.String(), start: i}
		i = skipSpace(raw, i+int(dec.InputOffset()))
		if i >= len(raw) || raw[i] != ':' {
			return jsonObject{}, errNotObject
		}
		m.valueStart = skipSpace(raw, i+1)
		dec = jsontext.NewDecoder(bytes.NewReader(raw[m.valueStart:]))
		if _, err := dec.ReadValue(); err != nil {
			return jsonObject{}, errNotObject
		}
		m.valueEnd = m.valueStart + int(dec.InputOffset())
		o.members = append(o.members, m)
		i = skipSpace(raw, m.valueEnd)
		switch {
		case i < len(raw) && raw[i] == ',':
			i = skipSpace(raw, i+1)
		case i < len(raw) && raw[i] == '}':
			o.close = i
			return o, nil
		default:
			return jsonObject{}, errNotObject
		}
	}
}

func (o jsonObject) find(key string) (jsonMember, int, bool) {
	for i, m := range o.members {
		if m.key == key {
			return m, i, true
		}
	}
	return jsonMember{}, -1, false
}

func topObject(raw []byte) (jsonObject, error) {
	return scanObject(raw, skipSpace(raw, 0))
}

func lineIndent(raw []byte, pos int) (string, bool) {
	start := bytes.LastIndexByte(raw[:pos], '\n') + 1
	indent := raw[start:pos]
	if len(bytes.Trim(indent, " \t")) != 0 {
		return "", false
	}
	return string(indent), true
}

func splice(raw []byte, from, to int, text string) []byte {
	out := make([]byte, 0, len(raw)+len(text))
	out = append(out, raw[:from]...)
	out = append(out, text...)
	return append(out, raw[to:]...)
}

func quoted(s string) string {
	q, _ := jsontext.AppendQuote(nil, s)
	return string(q)
}

func memberText(indent string, kv [2]string) string {
	return indent + quoted(kv[0]) + ": " + quoted(kv[1])
}

func addEnvLines(raw []byte, lines [][2]string) ([]byte, []string, bool, error) {
	top, err := topObject(raw)
	if err != nil {
		return nil, nil, false, err
	}
	unit := "  "
	topIndent := unit
	if len(top.members) > 0 {
		if ind, ok := lineIndent(raw, top.members[0].start); ok && ind != "" {
			topIndent, unit = ind, ind
		}
	}
	env, _, hasEnv := top.find(envKey)
	if !hasEnv {
		var b bytes.Buffer
		b.WriteString(quoted(envKey) + ": {\n")
		for i, kv := range lines {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(memberText(topIndent+unit, kv))
		}
		b.WriteString("\n" + topIndent + "}")
		keys := lineKeys(lines)
		if len(top.members) == 0 {
			return splice(raw, top.open+1, top.close, "\n"+topIndent+b.String()+"\n"), keys, true, nil
		}
		last := top.members[len(top.members)-1]
		return splice(raw, last.valueEnd, last.valueEnd, ",\n"+topIndent+b.String()), keys, true, nil
	}
	obj, err := scanObject(raw, env.valueStart)
	if err != nil {
		return nil, nil, false, fmt.Errorf("env: %w", err)
	}
	var keys []string
	var b bytes.Buffer
	if len(obj.members) == 0 {
		outer, _ := lineIndent(raw, env.start)
		for i, kv := range lines {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString("\n" + memberText(outer+unit, kv))
			keys = append(keys, kv[0])
		}
		return splice(raw, obj.open+1, obj.close, b.String()+"\n"+outer), keys, false, nil
	}
	indent, _ := lineIndent(raw, obj.members[0].start)
	for _, kv := range lines {
		if _, _, present := obj.find(kv[0]); present {
			continue
		}
		b.WriteString(",\n" + memberText(indent, kv))
		keys = append(keys, kv[0])
	}
	last := obj.members[len(obj.members)-1]
	return splice(raw, last.valueEnd, last.valueEnd, b.String()), keys, false, nil
}

func removeMember(raw []byte, o jsonObject, idx int) []byte {
	m := o.members[idx]
	switch {
	case idx > 0:
		return splice(raw, o.members[idx-1].valueEnd, m.valueEnd, "")
	case len(o.members) > 1:
		return splice(raw, m.start, o.members[1].start, "")
	}
	return splice(raw, o.open+1, o.close, "")
}

func envValue(raw []byte, o jsonObject, key string) (string, bool) {
	m, _, ok := o.find(key)
	if !ok {
		return "", false
	}
	var v string
	if err := jsonUnquote(raw[m.valueStart:m.valueEnd], &v); err != nil {
		return "", true
	}
	return v, true
}

func jsonUnquote(raw []byte, v *string) error {
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.ReadToken()
	if err != nil {
		return err
	}
	if tok.Kind() != '"' {
		return errors.New("not a string")
	}
	*v = tok.String()
	return nil
}

func envObject(raw []byte) (jsonObject, jsonObject, bool, error) {
	top, err := topObject(raw)
	if err != nil {
		return jsonObject{}, jsonObject{}, false, err
	}
	env, _, ok := top.find(envKey)
	if !ok {
		return top, jsonObject{}, false, nil
	}
	obj, err := scanObject(raw, env.valueStart)
	if err != nil {
		return jsonObject{}, jsonObject{}, false, fmt.Errorf("env: %w", err)
	}
	return top, obj, true, nil
}

type userSettings struct {
	path    string
	name    string
	raw     []byte
	existed bool
	perm    fs.FileMode
}

func readUserSettings(path string) (userSettings, error) {
	s := userSettings{path: path, perm: 0o600}
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.raw = []byte("{}\n")
		return s, nil
	case err != nil:
		return s, fmt.Errorf("stat %s: %w", path, err)
	}
	if s.raw, err = os.ReadFile(path); err != nil {
		return s, fmt.Errorf("read %s: %w", path, err)
	}
	s.existed, s.perm = true, info.Mode().Perm()
	if _, err := topObject(s.raw); err != nil {
		return s, fmt.Errorf("%s is not a JSON object, fix or move it first", path)
	}
	return s, nil
}

func (s userSettings) backup(dir string, now time.Time) (string, error) {
	if !s.existed {
		return "", nil
	}
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		return "", fmt.Errorf("backup dir: %w", err)
	}
	name := s.name
	if name == "" {
		name = claudeAgent.backupName
	}
	path := filepath.Join(dir, name+"-"+now.UTC().Format("20060102T150405.000000000Z")+".json")
	if err := fsutil.CreateExclusive(path, s.raw, 0o600); err != nil {
		return "", fmt.Errorf("back up %s: %w", s.path, err)
	}
	return path, nil
}

func (s userSettings) write(next []byte, dir string, now time.Time) (string, error) {
	backup, err := s.backup(dir, now)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return "", fmt.Errorf("create %s: %w", filepath.Dir(s.path), err)
	}
	if err := fsutil.WriteFileAtomic(s.path, next, s.perm); err != nil {
		return "", fmt.Errorf("write %s: %w", s.path, err)
	}
	return backup, nil
}

func installOTelLines(path string, port int, secret, backupDir string, now time.Time) (*config.OTel, string, string, error) {
	s, err := readUserSettings(path)
	if err != nil {
		return nil, "", "", err
	}
	_, env, hasEnv, err := envObject(s.raw)
	if err != nil {
		return nil, "", "", fmt.Errorf("%s: %w", path, err)
	}
	lines := otelLines(port, secret)
	if hasEnv {
		for _, key := range append(lineKeys(lines), foreignOTelKeys...) {
			if _, present := envValue(s.raw, env, key); present {
				return nil, fmt.Sprintf("%s already sets %s, kept as it is", path, key), "", nil
			}
		}
	}
	next, added, createdEnv, err := addEnvLines(s.raw, lines)
	if err != nil {
		return nil, "", "", fmt.Errorf("%s: %w", path, err)
	}
	backup, err := s.write(next, backupDir, now)
	if err != nil {
		return nil, "", "", err
	}
	o := &config.OTel{Port: port, Settings: path, Added: added, CreatedEnv: createdEnv, CreatedFile: !s.existed}
	if backup != "" {
		o.Backups = []string{backup}
	}
	return o, "", backup, nil
}

func lineKeys(lines [][2]string) []string {
	keys := make([]string, len(lines))
	for i, kv := range lines {
		keys[i] = kv[0]
	}
	return keys
}

func rotateOTelSecret(o *config.OTel, secret, backupDir string, now time.Time) (string, error) {
	s, err := readUserSettings(o.Settings)
	if err != nil {
		return "", err
	}
	raw := s.raw
	for _, key := range []string{"OTEL_EXPORTER_OTLP_LOGS_HEADERS", "OTEL_EXPORTER_OTLP_METRICS_HEADERS"} {
		_, env, ok, err := envObject(raw)
		if err != nil || !ok {
			return "", fmt.Errorf("%s no longer has the telemetry lines: run euthyne uninstall then euthyne init", o.Settings)
		}
		m, _, present := env.find(key)
		if !present || !slices.Contains(o.Added, key) {
			return "", fmt.Errorf("%s no longer has %s: run euthyne uninstall then euthyne init", o.Settings, key)
		}
		raw = splice(raw, m.valueStart, m.valueEnd, quoted(otel.HeaderValue(secret)))
	}
	backup, err := s.write(raw, backupDir, now)
	if backup != "" {
		o.Backups = append(o.Backups, backup)
	}
	return backup, err
}

func deleteBackups(dir string, paths []string) error {
	var errs []error
	for _, p := range paths {
		if filepath.Dir(p) != filepath.Clean(dir) {
			errs = append(errs, fmt.Errorf("backup %s is outside %s, left in place", p, dir))
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("delete backup %s: %w", p, err))
		}
	}
	return errors.Join(errs...)
}

func removeOTelLines(o *config.OTel, secret, backupDir string, now time.Time) ([]string, error) {
	s, err := readUserSettings(o.Settings)
	if err != nil {
		return nil, err
	}
	if !s.existed {
		return nil, deleteBackups(backupDir, o.Backups)
	}
	want := map[string]string{}
	for _, kv := range otelLines(o.Port, secret) {
		want[kv[0]] = kv[1]
	}
	raw := s.raw
	var kept []string
	for _, key := range o.Added {
		_, env, ok, err := envObject(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", o.Settings, err)
		}
		if !ok {
			break
		}
		m, idx, present := env.find(key)
		if !present {
			continue
		}
		var current string
		if jsonUnquote(raw[m.valueStart:m.valueEnd], &current) != nil || current != want[key] {
			kept = append(kept, key)
			continue
		}
		raw = removeMember(raw, env, idx)
	}
	if o.CreatedEnv {
		top, env, ok, err := envObject(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", o.Settings, err)
		}
		if ok && len(env.members) == 0 {
			_, idx, _ := top.find(envKey)
			raw = removeMember(raw, top, idx)
		}
	}
	backups := o.Backups
	switch {
	case bytes.Equal(raw, s.raw):
	case o.CreatedFile && bytes.Equal(bytes.TrimSpace(raw), []byte("{}")):
		backup, err := s.backup(backupDir, now)
		if err != nil {
			return nil, err
		}
		backups = append(backups, backup)
		if err := os.Remove(s.path); err != nil {
			return nil, fmt.Errorf("remove %s that init created: %w", s.path, err)
		}
	default:
		backup, err := s.write(raw, backupDir, now)
		if err != nil {
			return nil, err
		}
		backups = append(backups, backup)
	}
	return kept, deleteBackups(backupDir, backups)
}
