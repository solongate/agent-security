// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package shared

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

var awsShaped = "AKIA" + strings.Repeat("Q", 16)

func TestDLPCustomRegexIsMatchedAsARegex(t *testing.T) {
	openAI := "sk-" + strings.Repeat("a1", 16)
	cases := []struct{ name, re, text string }{
		{"#202", `AKIA[0-9A-Z]{16}`, `{"command":"echo ` + awsShaped + `"}`},
		{"#136", `^sk-[a-zA-Z0-9]{32}$`, openAI},
	}
	for _, c := range cases {
		cfg := &DLPConfig{Custom: []DLPCustom{{Name: "mine", Re: c.re, Regex: true}}}
		if got := DLPScanViews(c.text, cfg); got != "mine" {
			t.Errorf("%s: DLPScanViews = %q, want a hit", c.name, got)
		}
		encoded := "echo " + base64.StdEncoding.EncodeToString([]byte(c.text)) + " | base64 -d"
		if got := DLPScanViews(encoded, cfg); got != "mine" {
			t.Errorf("%s: DLPScanViews on base64 = %q, want a hit", c.name, got)
		}
	}
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "mine", Re: `AKIA[0-9A-Z]{16}`, Regex: true}}}
	if got := DLPScan(awsShaped, cfg); got != "mine" {
		t.Errorf("DLPScan = %q, want a hit", got)
	}
	if got := DLPScanViews(`printf AKIA""`+awsShaped[4:], cfg); got != "mine" {
		t.Errorf("DLPScanViews split by shell quotes = %q, want a hit", got)
	}
	if got := DLPScanViews(strings.ToLower(awsShaped), cfg); got != "" {
		t.Errorf("lower case text hit %q, want a regex to keep the case it was written in", got)
	}
}

// The decoded views are read as one stream, so an expression can span tokens
// the way a glob can.
func TestDLPCustomRegexAcrossBase64Tokens(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString
	text := enc([]byte("alpha marker")) + " " + enc([]byte("beta marker"))
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "span", Re: `alpha\s+marker\s+beta`, Regex: true}}}
	if got := DLPScanViews(text, cfg); got != "span" {
		t.Errorf("DLPScanViews = %q, want span", got)
	}
}

// An entry stored before the field existed has to keep meaning what it meant,
// including one whose text happens to be a regex.
func TestDLPCustomWithoutTheFlagStaysAGlob(t *testing.T) {
	var cfg DLPConfig
	stored := `{"patterns":[],"custom":[{"name":"g","re":"*COMPANYSECRET*"},{"name":"r","re":"AKIA[0-9A-Z]{16}"}]}`
	if err := json.Unmarshal([]byte(stored), &cfg); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{
		"x-companysecret-y": "g",
		awsShaped:           "",
		"akia[0-9a-z]{16}":  "r",
	} {
		if got := DLPScanViews(text, &cfg); got != want {
			t.Errorf("DLPScanViews(%q) = %q, want %q", text, got, want)
		}
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != stored {
		t.Errorf("a glob config is written back as %s, want it unchanged: %s", out, stored)
	}
}

func TestDLPCustomRegexThatCannotBeUsedIsSkipped(t *testing.T) {
	bad := []string{
		"", "   ", // blank
		"(foo", "[", "*COMPANYSECRET*", `(?=x)`, `\1`, strings.Repeat("(", 5000), // invalid
		"a*", "a?", "(a|)", "^", "$", "^$", "()", "a{0,3}", "(?i)", `(?m)^`, // match ""
		`\b`, `\B`, `a*\b`, `\bx*\b`, `(\b|foo)+`, `foo|\b`, // match nothing, only next to text
	}
	for _, expr := range bad {
		c := DLPCustom{Name: "bad", Re: expr, Regex: true}
		if re, err := c.Compile(); err == nil {
			t.Errorf("Compile(%.40q) = %v, want an error", expr, re)
		}
		cfg := &DLPConfig{Custom: []DLPCustom{c, {Name: "good", Re: `AKIA[0-9A-Z]{16}`, Regex: true}}}
		if got := DLPScanViews("echo hello world aGVsbG8gd29ybGQgaGVsbG8=", cfg); got != "" {
			t.Errorf("%.40q hit harmless text as %q", expr, got)
		}
		if got := DLPScanViews(awsShaped, cfg); got != "good" {
			t.Errorf("beside %.40q the good pattern gave %q, want good", expr, got)
		}
	}
	for _, expr := range []string{"a", "a+", "a*b", `\bfoo\b`, "^a", "(a|b)", "a{1,3}", ".", `(?i)key-\d+`, " x "} {
		if _, err := (DLPCustom{Re: expr, Regex: true}).Compile(); err != nil {
			t.Errorf("Compile(%q) = %v, want it accepted", expr, err)
		}
	}
}

func TestDLPCustomTextAnchored(t *testing.T) {
	for expr, want := range map[string]bool{
		`^sk-[a-z]{32}$`: true, `foo$`: true, `(^a|^b)`: true, `\Afoo`: true,
		`sk-[a-z]{32}`: false, `(^|\s)foo`: false, `(?m)^foo$`: false, `\^foo\$`: false, `(foo`: false,
	} {
		if got := (DLPCustom{Re: expr, Regex: true}).TextAnchored(); got != want {
			t.Errorf("TextAnchored(%q) = %v, want %v", expr, got, want)
		}
	}
	if (DLPCustom{Re: "^foo$"}).TextAnchored() {
		t.Error("a glob has no anchors")
	}
}
