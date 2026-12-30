// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package cliutil

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

type ParsedArgs struct {
	positionals []string
	flags       map[string]any
}

// boolOnlyFlags are flags this CLI never gives a value: a bare token right
// after one of them is a positional (often a subcommand), not the flag's
// value, even though syntactically it looks the same as "--name value".
var boolOnlyFlags = map[string]bool{
	"json":       true,
	"help":       true,
	"off":        true,
	"clear":      true,
	"local-only": true,
	"cloud-only": true,
}

func Parse(argv []string) ParsedArgs {
	p := ParsedArgs{flags: map[string]any{}}
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if !strings.HasPrefix(tok, "--") {
			p.positionals = append(p.positionals, tok)
			continue
		}
		body := tok[2:]
		if eq := strings.IndexByte(body, '='); eq != -1 {
			p.flags[body[:eq]] = body[eq+1:]
			continue
		}
		if !boolOnlyFlags[body] && i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "--") {
			p.flags[body] = argv[i+1]
			i++
			continue
		}
		p.flags[body] = true
	}
	return p
}

func (p ParsedArgs) FlagStr(name string) string {
	v, _ := p.FlagStrOK(name)
	return v
}

func (p ParsedArgs) FlagStrOK(name string) (string, bool) {
	v, ok := p.flags[name].(string)
	return v, ok
}

func (p ParsedArgs) FlagNum(name string) int {
	n, _ := p.FlagNumOK(name)
	return n
}

func (p ParsedArgs) FlagNumOK(name string) (int, bool) {
	s := p.FlagStr(name)
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseFloat(s, 64)
	// Converting a float outside the int range gives a platform-dependent value (on amd64,
	// math.MinInt64 for 1e30), so such values are rejected like Inf and NaN.
	if err != nil || math.IsNaN(n) || n < math.MinInt || n >= math.MaxInt+1 {
		return 0, false
	}
	return int(n), true
}

// FlagCount reads a flag that counts something, such as a row limit or a number of days. It
// returns 0 and no error when the flag is not given, so the caller applies its own default, and
// an error naming the flag when the value is not a number from 1 to max (max <= 0: no upper
// bound), so a bad value is reported instead of silently replaced.
func (p ParsedArgs) FlagCount(name string, max int) (int, error) {
	s := p.FlagStr(name)
	if s == "" {
		return 0, nil
	}
	n, ok := p.FlagNumOK(name)
	switch {
	case max > 0 && (!ok || n < 1 || n > max):
		return 0, fmt.Errorf("--%s: must be a number from 1 to %d, got %s", name, max, s)
	case !ok || n < 1:
		return 0, fmt.Errorf("--%s: must be a positive number, got %s", name, s)
	}
	return n, nil
}

func (p ParsedArgs) FlagBool(name string) bool {
	switch v := p.flags[name].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

func (p ParsedArgs) Positional(i int) string {
	if i < len(p.positionals) {
		return p.positionals[i]
	}
	return ""
}

func (p ParsedArgs) Rest(i int) string {
	if i >= len(p.positionals) {
		return ""
	}
	return strings.Join(p.positionals[i:], " ")
}

func (p ParsedArgs) Tail(i int) ParsedArgs {
	if i >= len(p.positionals) {
		return ParsedArgs{flags: p.flags}
	}
	return ParsedArgs{positionals: p.positionals[i:], flags: p.flags}
}
