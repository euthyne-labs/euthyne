package capture

import (
	"fmt"
	"path/filepath"
	"regexp"
	"unicode/utf8"
)

const (
	MaxPayloadBytes = 32 << 20
	maxDurationMS   = 7 * 24 * 60 * 60 * 1000
	maxBranchBytes  = 255
	maxPathBytes    = 4096
	maxCWDBytes     = 4096
)

var (
	eventPattern = regexp.MustCompile(`^[A-Za-z]{1,64}$`)
	namePattern  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,256}$`)
	idPattern    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	modelPattern = regexp.MustCompile(`^[A-Za-z0-9_.:/@\[\]+-]{1,128}$`)
	modePattern  = regexp.MustCompile(`^[A-Za-z]{1,32}$`)
	headPattern  = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

func (h claudeHook) validate() error {
	if !eventPattern.MatchString(h.Event) {
		return invalidField("hook_event_name", h.Event)
	}
	if !filepath.IsAbs(h.CWD) || !plainText(h.CWD, maxCWDBytes) {
		return invalidField("cwd", h.CWD)
	}
	checks := []struct {
		field   string
		value   string
		pattern *regexp.Regexp
	}{
		{"tool_name", h.ToolName, namePattern},
		{"tool_use_id", h.ToolUseID, idPattern},
		{"agent_id", h.AgentID, idPattern},
		{"agent_type", h.AgentType, namePattern},
	}
	for _, c := range checks {
		if c.value != "" && !c.pattern.MatchString(c.value) {
			return invalidField(c.field, c.value)
		}
	}
	if h.PermissionMode != "" && !modePattern.MatchString(h.PermissionMode) {
		return invalidField("permission_mode", h.PermissionMode)
	}
	if h.DurationMS != nil && (*h.DurationMS < 0 || *h.DurationMS > maxDurationMS) {
		return malformed("hook payload field duration_ms is out of range")
	}
	if h.TranscriptPath != "" && (!filepath.IsAbs(h.TranscriptPath) || !plainText(h.TranscriptPath, maxPathBytes)) {
		return invalidField("transcript_path", h.TranscriptPath)
	}
	return nil
}

func validModel(id string) error {
	if !modelPattern.MatchString(id) {
		return invalidField("model", id)
	}
	return nil
}

func (r repoState) validate() error {
	if r.Branch != "" && !plainText(r.Branch, maxBranchBytes) {
		return invalidField("branch", r.Branch)
	}
	if r.Head != "" && !headPattern.MatchString(r.Head) {
		return invalidField("HEAD", r.Head)
	}
	return nil
}

func validPath(rel string) error {
	if !plainText(rel, maxPathBytes) {
		return invalidField("file path", rel)
	}
	return nil
}

func plainText(s string, maxBytes int) bool {
	if len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

type MalformedError struct {
	Reason string
}

func (e *MalformedError) Error() string {
	return "hook payload metadata is not valid: " + e.Reason
}

func malformed(format string, args ...any) error {
	return &MalformedError{Reason: fmt.Sprintf(format, args...)}
}

func invalidField(field, value string) error {
	return malformed("%s is not valid receipt metadata (%d bytes, value withheld)", field, len(value))
}
