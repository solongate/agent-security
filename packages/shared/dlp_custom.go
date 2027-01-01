// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package shared

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"strings"
)

// Compile is the only way a custom pattern becomes an expression. Every
// scanner and the redactor go through it, so none of them can read an entry as
// the other kind: a regex read as a glob never matches, silently (#202).
func (c DLPCustom) Compile() (*regexp.Regexp, error) {
	if c.Regex {
		return compileDLPRegex(c.Re)
	}
	return GlobToRegexp(c.Re)
}

// compileDLPRegex adds no flags, so an expression means what was written,
// case included, the way the built-in patterns do. It refuses one that can
// match without consuming a character: that hits every call (#276 is the same
// for globs), and leaves redaction nothing to mask. Testing it against "" would
// miss \b, which matches no empty text but nearly every other one.
func compileDLPRegex(expr string) (*regexp.Regexp, error) {
	if strings.TrimSpace(expr) == "" {
		return nil, errors.New("empty DLP custom pattern")
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if matchesNothing(tree) {
		return nil, errors.New("it can match empty text, so it would hit everything")
	}
	return re, nil
}

// matchesNothing reports whether re has a match that is zero characters long.
func matchesNothing(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return false
	case syntax.OpLiteral:
		return len(re.Rune) == 0
	case syntax.OpCapture, syntax.OpPlus:
		return matchesNothing(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min == 0 || matchesNothing(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !matchesNothing(sub) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if matchesNothing(sub) {
				return true
			}
		}
		return false
	}
	// Star, quest, and the anchors and word boundaries.
	return true
}

// TextAnchored reports whether a regex can only match at the very start or end
// of the scanned text. That text is a call's arguments as one JSON object, or a
// whole file, so such a pattern is valid and still misses the secret inside.
func (c DLPCustom) TextAnchored() bool {
	if !c.Regex {
		return false
	}
	tree, err := syntax.Parse(c.Re, syntax.Perl)
	return err == nil && needsTextEdge(tree)
}

func needsTextEdge(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpEndText:
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return needsTextEdge(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min > 0 && needsTextEdge(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if needsTextEdge(sub) {
				return true
			}
		}
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if !needsTextEdge(sub) {
				return false
			}
		}
		return true
	}
	return false
}
