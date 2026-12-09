package capture

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/euthyne-labs/euthyne/internal/jcs"
	"github.com/euthyne-labs/euthyne/internal/mandate"
	"github.com/euthyne-labs/euthyne/internal/receipt"
)

const (
	HarnessCodex    = harnessCodex
	HarnessCursor   = harnessCursor
	HarnessCopilot  = harnessCopilot
	HarnessOpenCode = harnessOpenCode
	HarnessGemini   = harnessGemini
)

type adapter interface {
	harness() string
	decode(cfg Config, raw []byte) (event, error)
	settings(cfg Config, ev event, projectDir string) mandate.Source
	checkDirs(cfg Config) (home, userDir string)
	usage(cfg Config, ev event) (receipt.Counters, []string, string, error)
	lateUsage(cfg Config) bool
}

type event struct {
	session    string
	cwd        string
	native     string
	eventType  string
	mode       string
	transcript string
	tool       *receipt.Tool
	agent      *receipt.Agent
	paths      []pathRef
	web        webAccess
	content    []contentField
	checks     []mandate.ActionInput
	policy     []mandate.ActionInput
	partial    bool
	pre        bool
	ends       bool
	reported   *reportedUsage
	model      func(cfg Config, current receipt.Model) (receipt.Model, error)
}

type reportedUsage struct {
	total  receipt.Counters
	models []string
}

type pathRef struct {
	field string
	value string
}

type contentField struct {
	name string
	raw  json.RawMessage
}

var adapters = []adapter{claudeAdapter{}, codexAdapter{}, cursorAdapter{}, grokAdapter{}, copilotAdapter{}, openCodeAdapter{}, devinAdapter{}, geminiAdapter{}, antigravityAdapter{}, hermesAdapter{}}

func Harnesses() []string {
	names := make([]string, len(adapters))
	for i, a := range adapters {
		names[i] = a.harness()
	}
	return names
}

func adapterFor(harness string) (adapter, error) {
	if harness == "" {
		return claudeAdapter{}, nil
	}
	for _, a := range adapters {
		if a.harness() == harness {
			return a, nil
		}
	}
	return nil, fmt.Errorf("no capture adapter for harness %q", harness)
}

var checkSeverity = map[string]int{mandate.ResultIn: 0, mandate.ResultUnknown: 1, mandate.ResultOut: 2}

func evaluate(s *mandate.Subject, checks []mandate.ActionInput, partial bool) mandate.CheckResult {
	undecidable := mandate.CheckResult{Result: mandate.ResultUnknown, Source: mandate.SourceNone, Reason: mandate.ReasonUndecidable}
	if len(checks) == 0 {
		return undecidable
	}
	strictest := mandate.Evaluate(s, checks[0])
	for _, in := range checks[1:] {
		if r := mandate.Evaluate(s, in); checkSeverity[r.Result] > checkSeverity[strictest.Result] {
			strictest = r
		}
	}
	if partial && checkSeverity[strictest.Result] < checkSeverity[mandate.ResultUnknown] {
		return undecidable
	}
	return strictest
}

func commitments(key []byte, receiptID string, raw []byte, content []contentField, web webAccess) ([]receipt.Subject, error) {
	payload, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, malformed("commit hook_payload: not I-JSON")
	}
	subjects := []receipt.Subject{receipt.Commit(key, receiptID, "hook_payload", payload)}
	for _, f := range content {
		value := bytes.TrimSpace(f.raw)
		if len(value) == 0 || string(value) == "null" {
			continue
		}
		canonical, err := jcs.Canonicalize(value)
		if err != nil {
			return nil, malformed("commit %s: not I-JSON", f.name)
		}
		subjects = append(subjects, receipt.Commit(key, receiptID, f.name, canonical))
	}
	if web.hasData {
		value, err := json.Marshal(web.value)
		if err != nil {
			return nil, fmt.Errorf("commit %s: %w", web.field, err)
		}
		canonical, err := jcs.Canonicalize(value)
		if err != nil {
			return nil, malformed("commit %s: not I-JSON", web.field)
		}
		subjects = append(subjects, receipt.Commit(key, receiptID, web.field, canonical))
	}
	return subjects, nil
}

func touchedFiles(paths []pathRef, cwd string, repo repoState) ([]receipt.File, error) {
	var files []receipt.File
	for _, p := range paths {
		if !plainText(p.value, maxPathBytes) {
			return nil, invalidField(p.field, p.value)
		}
		file, ok, err := repoFile(p.value, cwd, repo)
		if err != nil {
			return nil, err
		}
		if ok {
			files = append(files, file)
		}
	}
	return files, nil
}
