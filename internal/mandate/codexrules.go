package mandate

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	listAllowIdx = iota
	listAskIdx
	listDenyIdx
)

var (
	errUnsupported = errors.New("outside the supported prefix_rule subset")
	ruleKeywords   = map[string]bool{"pattern": true, "decision": true, "justification": true, "match": true, "not_match": true}
	ruleDecisions  = map[string]int{"allow": listAllowIdx, "prompt": listAskIdx, "forbidden": listDenyIdx}
)

type starToken struct {
	kind  byte
	text  string
	value string
}

const (
	tokIdent  = 'i'
	tokString = 's'
	tokPunct  = 'p'
)

type prefixRule struct {
	text string
	list int
}

func lexStarlark(src string) ([]starToken, error) {
	var out []starToken
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '(' || c == ')' || c == '[' || c == ']' || c == ',' || c == '=':
			out = append(out, starToken{kind: tokPunct, text: string(c)})
			i++
		case c == '"' || c == '\'' || ((c == 'r' || c == 'R') && i+1 < len(src) && (src[i+1] == '"' || src[i+1] == '\'')):
			tok, n, err := lexString(src[i:])
			if err != nil {
				return nil, err
			}
			out = append(out, tok)
			i += n
		case isIdentStart(c):
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			out = append(out, starToken{kind: tokIdent, text: src[i:j]})
			i = j
		default:
			return nil, fmt.Errorf("%w: character %q", errUnsupported, c)
		}
	}
	return out, nil
}

func lexString(s string) (starToken, int, error) {
	raw := s[0] == 'r' || s[0] == 'R'
	start := 0
	if raw {
		start = 1
	}
	q := s[start]
	triple := strings.HasPrefix(s[start:], strings.Repeat(string(q), 3))
	delim := string(q)
	if triple {
		delim = strings.Repeat(string(q), 3)
	}
	var b strings.Builder
	for i := start + len(delim); i < len(s); {
		if strings.HasPrefix(s[i:], delim) {
			n := i + len(delim)
			return starToken{kind: tokString, text: s[:n], value: b.String()}, n, nil
		}
		c := s[i]
		switch {
		case c == '\n' && !triple:
			return starToken{}, 0, errors.New("unterminated string")
		case c == '\\' && i+1 < len(s):
			if raw {
				b.WriteByte(c)
				b.WriteByte(s[i+1])
				i += 2
				continue
			}
			v, n, ok := unescape(s[i:])
			if !ok {
				return starToken{}, 0, fmt.Errorf("%w: escape %q", errUnsupported, s[i:i+2])
			}
			b.WriteString(v)
			i += n
		default:
			b.WriteByte(c)
			i++
		}
	}
	return starToken{}, 0, errors.New("unterminated string")
}

func unescape(s string) (string, int, bool) {
	switch s[1] {
	case '\\', '\'', '"':
		return s[1:2], 2, true
	case 'n':
		return "\n", 2, true
	case 't':
		return "\t", 2, true
	case 'r':
		return "\r", 2, true
	case '\n':
		return "", 2, true
	}
	return "", 0, false
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || c >= '0' && c <= '9'
}

func prefixRules(src string) ([]prefixRule, error) {
	toks, err := lexStarlark(src)
	if err != nil {
		return nil, err
	}
	p := ruleParser{toks: toks}
	var out []prefixRule
	for !p.done() {
		r, err := p.call()
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

type ruleParser struct {
	toks []starToken
	at   int
}

func (p *ruleParser) done() bool { return p.at >= len(p.toks) }

func (p *ruleParser) next() (starToken, bool) {
	if p.done() {
		return starToken{}, false
	}
	t := p.toks[p.at]
	p.at++
	return t, true
}

func (p *ruleParser) peekPunct(s string) bool {
	return !p.done() && p.toks[p.at].kind == tokPunct && p.toks[p.at].text == s
}

func (p *ruleParser) expect(kind byte, text string) error {
	t, ok := p.next()
	if !ok || t.kind != kind || (text != "" && t.text != text) {
		return fmt.Errorf("%w: expected %q", errUnsupported, text)
	}
	return nil
}

func (p *ruleParser) call() (prefixRule, error) {
	if err := p.expect(tokIdent, "prefix_rule"); err != nil {
		return prefixRule{}, err
	}
	if err := p.expect(tokPunct, "("); err != nil {
		return prefixRule{}, err
	}
	var args []string
	seen := map[string]bool{}
	list, hasPattern := listAllowIdx, false
	for !p.peekPunct(")") {
		name, ok := p.next()
		if !ok || name.kind != tokIdent || !ruleKeywords[name.text] || seen[name.text] {
			return prefixRule{}, fmt.Errorf("%w: argument", errUnsupported)
		}
		seen[name.text] = true
		if err := p.expect(tokPunct, "="); err != nil {
			return prefixRule{}, err
		}
		value, strs, err := p.value()
		if err != nil {
			return prefixRule{}, err
		}
		switch name.text {
		case "decision":
			idx, known := ruleDecisions[singleString(strs, value)]
			if !known {
				return prefixRule{}, fmt.Errorf("%w: decision", errUnsupported)
			}
			list = idx
		case "pattern":
			if !strings.HasPrefix(value, "[") || len(strs) == 0 {
				return prefixRule{}, fmt.Errorf("%w: pattern", errUnsupported)
			}
			hasPattern = true
		}
		args = append(args, name.text+" = "+value)
		if p.peekPunct(",") {
			p.at++
			continue
		}
		if !p.peekPunct(")") {
			return prefixRule{}, fmt.Errorf("%w: separator", errUnsupported)
		}
	}
	p.at++
	if !hasPattern {
		return prefixRule{}, fmt.Errorf("%w: no pattern", errUnsupported)
	}
	return prefixRule{text: "prefix_rule(" + strings.Join(args, ", ") + ")", list: list}, nil
}

func singleString(strs []string, value string) string {
	if len(strs) != 1 || strings.HasPrefix(value, "[") {
		return ""
	}
	return strs[0]
}

func (p *ruleParser) value() (string, []string, error) {
	t, ok := p.next()
	switch {
	case !ok:
		return "", nil, fmt.Errorf("%w: missing value", errUnsupported)
	case t.kind == tokString:
		return strconv.Quote(t.value), []string{t.value}, nil
	case t.kind == tokPunct && t.text == "[":
		var parts, strs []string
		for !p.peekPunct("]") {
			v, s, err := p.value()
			if err != nil {
				return "", nil, err
			}
			parts, strs = append(parts, v), append(strs, s...)
			if p.peekPunct(",") {
				p.at++
				continue
			}
			if !p.peekPunct("]") {
				return "", nil, fmt.Errorf("%w: list separator", errUnsupported)
			}
		}
		p.at++
		return "[" + strings.Join(parts, ", ") + "]", strs, nil
	}
	return "", nil, fmt.Errorf("%w: value %q", errUnsupported, t.text)
}
