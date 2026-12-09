package policy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/euthyne-labs/euthyne/internal/mandate"
)

const (
	SourceRule        = "rule"
	SourceDefault     = "default"
	SourceUndecidable = "undecidable"

	CauseNotDecidable = "not_decidable"
	CauseExpired      = "expired"
	CauseStale        = "status_stale"
	CauseRevoked      = "revoked"
	CauseMalformed    = "malformed"
	CauseError        = "error"
	CauseCacheMissing = "cache_missing"
	CauseCacheInvalid = "cache_invalid"
	CausePinMissing   = "pin_missing"
	CauseKeystore     = "keystore_unavailable"

	RuleDefault     = "default"
	RuleUndecidable = "undecidable"

	listAllow = "allow"
	listAsk   = "ask"
	listDeny  = "deny"

	modeUnknownName = "unknown"
)

var normalizedModes = []string{"ask", "accept_edits", "plan", "auto", "dont_ask", "bypass"}

const (
	levelAllow = iota
	levelAsk
	levelUndecidable
	levelDeny
)

type Input struct {
	Checks    []mandate.ActionInput `json:"checks"`
	Partial   bool                  `json:"partial,omitempty"`
	Human     string                `json:"human,omitempty"`
	AgentType string                `json:"agent_type,omitempty"`
	Mode      string                `json:"mode,omitempty"`
	Protect   Protection            `json:"protect"`
}

type Decision struct {
	Effect   string
	Rule     string
	Reason   string
	Source   string
	Cause    string
	Enforced bool
}

type outcome struct {
	level int
	rule  *Rule
	def   string
}

func Decide(s Subject, in Input) Decision {
	if d, ok := ProtectedDecision(&s, in); ok {
		return d
	}
	layers := []struct {
		rules []Rule
		def   string
	}{{s.Rules, s.DefaultEffect}}
	onUndecidable := s.OnUndecidable
	for _, g := range s.Grants {
		if !g.applies(in) {
			continue
		}
		def := g.DefaultEffect
		if def == "" {
			def = s.DefaultEffect
		}
		layers = append(layers, struct {
			rules []Rule
			def   string
		}{g.Rules, def})
		if g.OnUndecidable == EffectDeny {
			onUndecidable = EffectDeny
		}
	}
	final, decided := outcome{level: -1}, outcome{level: -1}
	for _, l := range layers {
		o, known := decideLayer(l.rules, l.def, in)
		if o.level > final.level {
			final = o
		}
		if known.level > decided.level {
			decided = known
		}
	}
	if final.level == levelUndecidable && onUndecidable == EffectAllow && decided.level > levelAllow {
		final = decided
	}
	d := Decision{Enforced: s.Enforcement == ModeEnforce}
	switch {
	case final.level == levelUndecidable:
		d.Effect, d.Rule, d.Source, d.Cause = onUndecidable, RuleUndecidable, SourceUndecidable, CauseNotDecidable
	case final.rule != nil:
		d.Effect, d.Rule, d.Reason, d.Source = final.rule.Effect, final.rule.ID, final.rule.Reason, SourceRule
	default:
		d.Effect, d.Rule, d.Source = final.def, RuleDefault, SourceDefault
	}
	return d
}

func Unavailable(s *Subject, cause string) Decision {
	d := Decision{Effect: EffectDeny, Rule: RuleUndecidable, Source: SourceUndecidable, Cause: cause, Enforced: true}
	if s == nil {
		return d
	}
	d.Enforced = s.Enforcement == ModeEnforce
	if cause != CauseRevoked {
		d.Effect = s.OnUndecidable
	}
	return d
}

func (g Grant) applies(in Input) bool {
	switch g.Kind {
	case KindTeam, KindPerson:
		return in.Human != "" && slices.ContainsFunc(g.Members, func(m string) bool { return strings.EqualFold(m, in.Human) })
	case KindSubagent:
		return in.AgentType != "" && slices.ContainsFunc(g.AgentTypes, func(a string) bool { return strings.EqualFold(a, in.AgentType) })
	}
	return false
}

func decideLayer(rules []Rule, def string, in Input) (outcome, outcome) {
	undecided := outcome{level: levelUndecidable}
	if len(in.Checks) == 0 || in.Partial {
		return undecided, outcome{level: -1}
	}
	lists := map[string][]string{}
	byMatch := map[string]*Rule{}
	modeHit := outcome{level: -1}
	modeUnknown := in.Mode == "" || mandate.NormalizeMode(in.Mode) == modeUnknownName
	for i := range rules {
		r := &rules[i]
		if isModeRule(r.Match) {
			switch {
			case modeUnknown && levelOf(r.Effect) > modeHit.level:
				modeHit = undecided
			case !modeUnknown && modeMatches(r.Match, in.Mode) && levelOf(r.Effect) > modeHit.level:
				modeHit = outcome{level: levelOf(r.Effect), rule: r}
			}
			continue
		}
		lists[r.Effect] = append(lists[r.Effect], r.Match)
		byMatch[r.Effect+"\x00"+r.Match] = r
	}
	worst, known := outcome{level: -1}, outcome{level: -1}
	if modeHit.level != levelUndecidable {
		known = modeHit
	}
	for _, c := range in.Checks {
		o := decideCheck(lists, byMatch, def, c)
		if o.level > worst.level {
			worst = o
		}
		if o.level != levelUndecidable && o.level > known.level {
			known = o
		}
	}
	if modeHit.level > worst.level {
		return modeHit, known
	}
	return worst, known
}

func decideCheck(lists map[string][]string, byMatch map[string]*Rule, def string, c mandate.ActionInput) outcome {
	if c.Tool == "" {
		return outcome{level: levelUndecidable}
	}
	for _, list := range []string{listDeny, listAsk} {
		match, m := mandate.MatchList(list, lists[list], c)
		switch m {
		case mandate.MatchHit:
			return outcome{level: levelOf(list), rule: byMatch[list+"\x00"+match]}
		case mandate.MatchUndecidable:
			return outcome{level: levelUndecidable}
		}
	}
	if match, m := mandate.MatchList(listAllow, lists[listAllow], c); m == mandate.MatchHit {
		return outcome{level: levelAllow, rule: byMatch[listAllow+"\x00"+match]}
	}
	return outcome{level: levelOf(def), def: def}
}

func levelOf(effect string) int {
	switch effect {
	case EffectDeny:
		return levelDeny
	case EffectAsk:
		return levelAsk
	}
	return levelAllow
}

func isModeRule(match string) bool {
	return strings.HasPrefix(match, "Mode(")
}

func modeMatches(match, mode string) bool {
	want := modeName(match)
	return mode != "" && (want == mode || want == mandate.NormalizeMode(mode) || mandate.NormalizeMode(want) == mandate.NormalizeMode(mode))
}

func modeName(match string) string {
	return strings.TrimSuffix(strings.TrimPrefix(match, "Mode("), ")")
}

func knownMode(name string) bool {
	return mandate.NormalizeMode(name) != modeUnknownName || slices.Contains(normalizedModes, name)
}

func (d Decision) Blocks() bool {
	return d.Enforced && d.Effect != EffectAllow
}

func (d Decision) Message() string {
	switch {
	case d.Source == SourceProtected:
		return fmt.Sprintf("Blocked by Euthyne rule %s: %s", d.Rule, d.Reason)
	case d.Source == SourceUndecidable && d.Effect == EffectDeny:
		return fmt.Sprintf("Blocked by organization policy: this action could not be evaluated (%s), so the policy fails closed", d.Cause)
	case d.Source == SourceDefault && d.Effect == EffectDeny:
		return "Blocked by organization policy rule default: no rule allows this action"
	case d.Source == SourceDefault:
		return "Organization policy rule default: no rule allows this action without confirmation"
	case d.Effect == EffectAsk:
		return fmt.Sprintf("Organization policy rule %s needs confirmation: %s", d.Rule, d.Reason)
	}
	return fmt.Sprintf("Blocked by organization policy rule %s: %s", d.Rule, d.Reason)
}
