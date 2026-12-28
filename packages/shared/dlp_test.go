// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package shared

import (
	"encoding/base64"
	"strings"
	"testing"
)

func allPatterns() *DLPConfig { return &DLPConfig{Patterns: DLPPatternNames()} }

func TestDLPPatternCountMatchesNames(t *testing.T) {
	if got, want := DLPPatternCount(), len(DLPPatternNames()); got != want {
		t.Fatalf("DLPPatternCount()=%d but DLPPatternNames() has %d entries", got, want)
	}

	if got := DLPPatternCount(); got != 70 {
		t.Fatalf("pattern count is %d, README and the three other copies say 70", got)
	}
}

func TestDLPPatternNamesAreUniqueAndIndexable(t *testing.T) {
	seen := map[string]bool{}
	for i, name := range DLPPatternNames() {
		if seen[name] {

			t.Errorf("duplicate pattern name %q", name)
		}
		seen[name] = true
		if DLPPatternIndex(name) != i {
			t.Errorf("DLPPatternIndex(%q)=%d, want %d", name, DLPPatternIndex(name), i)
		}
		if gotName, re := DLPPatternAt(i); gotName != name || re == nil {
			t.Errorf("DLPPatternAt(%d)=(%q,%v), want (%q, non-nil)", i, gotName, re, name)
		}
	}
	if DLPPatternIndex("a name no pattern has") != -1 {
		t.Error("DLPPatternIndex must return -1 for an unknown name")
	}
}

func TestDLPScanFindsAKnownSecret(t *testing.T) {
	cfg := allPatterns()

	cases := []struct {
		name, text string
	}{
		{"AWS access key", "AKIAIOSFODNN7EXAMPLE"},
		{"GitHub token", "ghp_" + strings.Repeat("a", 36)},
		{"Slack token", "xoxb-000000000000-000000000000-" + strings.Repeat("A", 24)},
		{"private key header", "-----BEGIN " + "RSA " + "PRIVATE KEY" + "-----"},
	}
	for _, c := range cases {
		if hit := DLPScan(c.text, cfg); hit == "" {
			t.Errorf("%s: DLPScan found nothing in %q", c.name, c.text)
		}
	}
}

func TestDLPScanIgnoresOrdinaryText(t *testing.T) {
	cfg := allPatterns()

	clean := []string{
		"func main() { fmt.Println(\"hello\") }",
		"git commit -m \"fix the thing\"",
		"SELECT id, name FROM users WHERE active = true",
		"https://github.com/solongate/agent-security",
		"",
	}
	for _, text := range clean {
		if hit := DLPScan(text, cfg); hit != "" {
			t.Errorf("DLPScan reported %q in ordinary text %q", hit, text)
		}
	}
}

func TestDLPScanNilConfigFindsNothing(t *testing.T) {

	if hit := DLPScan("AKIAIOSFODNN7EXAMPLE", nil); hit != "" {
		t.Errorf("a nil config reported %q; off must find nothing", hit)
	}
}

func TestDLPScanRespectsTheEnabledList(t *testing.T) {

	cfg := &DLPConfig{Patterns: []string{"Slack token"}}
	if hit := DLPScan("AKIAIOSFODNN7EXAMPLE", cfg); hit != "" {
		t.Errorf("a disabled pattern fired: %q", hit)
	}
	cfg = &DLPConfig{Patterns: []string{"AWS access key"}}
	if hit := DLPScan("AKIAIOSFODNN7EXAMPLE", cfg); hit == "" {
		names := strings.Join(DLPPatternNames(), ", ")
		t.Fatalf("the AWS pattern did not fire when enabled by name; names are: %s", names)
	}
}

func TestDLPScanViewsSeesThroughQuoting(t *testing.T) {
	cfg := allPatterns()
	split := `printf AKIA""IOSFODNN7EXAMPLE`

	if hit := DLPScan(split, cfg); hit != "" {
		t.Errorf("single-view DLPScan found %q in a split secret; it is not supposed to, "+
			"and callers that need it caught must use DLPScanViews", hit)
	}
	if hit := DLPScanViews(split, cfg); hit == "" {
		t.Fatalf("DLPScanViews missed a secret split across a quote: %s", split)
	}
}

func TestDLPScanViewsSeesThroughBase64(t *testing.T) {
	cfg := allPatterns()

	encoded := "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="
	if hit := DLPScanViews("echo "+encoded, cfg); hit == "" {
		t.Fatalf("DLPScanViews missed a base64-encoded secret")
	}
}

func TestDLPScanViewsFindsPrivateKeyAcrossBase64Tokens(t *testing.T) {
	encode := func(text string) string {
		return base64.StdEncoding.EncodeToString([]byte(text))
	}
	begin := "-----BEGIN " + "RSA " + "PRIVATE KEY" + "-----"
	end := "-----END " + "RSA " + "PRIVATE KEY" + "-----"
	text := strings.Join([]string{
		encode(begin),
		encode("dummy key body"),
		encode(end),
	}, " ")
	cfg := &DLPConfig{Patterns: []string{"Private key block"}}
	if hit := DLPScanViews(text, cfg); hit != "Private key block" {
		t.Fatalf("DLPScanViews found %q, want private key block", hit)
	}
}

func TestDLPPEMMatcherAcceptsClosingDelimiter(t *testing.T) {
	matcher := newDLPPEMMatcher()
	matcher.feed([]byte("-----BEGIN " + "RSA " + "PRIVATE KEY"))
	matcher.feed([]byte("-----"))
	if matcher.found {
		t.Fatal("matcher found a key before its end delimiter")
	}
	matcher.feed([]byte("\nkey body\n-----END " + "RSA " + "PRIVATE KEY"))
	matcher.feed([]byte("-----"))
	if !matcher.found {
		t.Fatal("matcher missed a valid PEM end delimiter")
	}
}

func TestDLPScanViewsCustomPatternAcrossBase64Tokens(t *testing.T) {
	encode := func(text string) string {
		return base64.StdEncoding.EncodeToString([]byte(text))
	}
	text := encode("alpha marker") + " " + encode("beta marker")
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "cross-token", Re: "alpha marker\nbeta marker"}}}
	if hit := DLPScanViews(text, cfg); hit != "cross-token" {
		t.Fatalf("DLPScanViews found %q, want cross-token", hit)
	}
}

func TestDLPScanViewsBuiltinPatternAcrossBase64Tokens(t *testing.T) {
	encode := func(text string) string {
		return base64.StdEncoding.EncodeToString([]byte(text))
	}
	text := encode("prefix Bearer") + " " + encode("testtokenvaluewithenoughcharacters123")
	cfg := &DLPConfig{Patterns: []string{"Bearer token"}}
	if hit := DLPScanViews(text, cfg); hit != "Bearer token" {
		t.Fatalf("DLPScanViews found %q, want Bearer token", hit)
	}
}

func TestDLPScanViewsCustomPatternCanMatchTrailingNewline(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("ends with marker"))
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "trailing-newline", Re: "ends with marker\n"}}}
	if hit := DLPScanViews(encoded, cfg); hit != "trailing-newline" {
		t.Fatalf("DLPScanViews found %q, want trailing-newline", hit)
	}
}

func TestDLPScanViewsContinuesAfterNonPrintableBase64Token(t *testing.T) {
	cfg := &DLPConfig{Patterns: []string{"AWS access key"}}
	nonPrintable := base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	secret := base64.StdEncoding.EncodeToString([]byte("AKIA" + "IOSFODNN7EXAMPLE"))
	if hit := DLPScanViews(nonPrintable+" "+secret, cfg); hit != "AWS access key" {
		t.Fatalf("DLPScanViews found %q after non-printable token, want AWS access key", hit)
	}
}

func TestDLPScanViewsDoesNotStopAfterSixtyBase64Tokens(t *testing.T) {
	cfg := allPatterns()

	// Seventy base64-looking tokens of noise ahead of a real encoded secret:
	// the secret is the 71st token, past the old cap of 60.
	noise := strings.Repeat("AAAAAAAAAAAAAAAA ", 70)
	encoded := "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="
	if hit := DLPScanViews(noise+encoded, cfg); hit == "" {
		t.Fatalf("DLPScanViews stopped scanning base64 after 60 tokens and missed the secret past them")
	}
}

// A '-' or '_' only lands mid-quartet when the encoded bytes are not plain
// ASCII (here a UTF-8 emoji), so these cases encode a non-ASCII prefix.
func urlSafeOnly(t *testing.T, text string) string {
	t.Helper()
	encoded := base64.RawURLEncoding.EncodeToString([]byte(text))
	if !strings.ContainsAny(encoded, "-_") {
		t.Fatalf("test input %q does not exercise the URL-safe alphabet: %s", text, encoded)
	}
	return encoded
}

func TestDLPScanViewsSeesThroughURLSafeBase64(t *testing.T) {
	cfg := allPatterns()

	encoded := urlSafeOnly(t, "\U0001F511 AKIAIOSFODNN7EXAMPLE")
	if hit := DLPScanViews("echo "+encoded, cfg); hit != "AWS access key" {
		t.Fatalf("DLPScanViews found %q in a URL-safe base64 secret %s, want AWS access key", hit, encoded)
	}
}

func TestDLPScanViewsCustomPatternInURLSafeBase64(t *testing.T) {
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "project marker", Re: "internal-project-*"}}}

	encoded := urlSafeOnly(t, "\U0001F511 internal-project-falcon")
	if hit := DLPScanViews("curl -d "+encoded, cfg); hit != "project marker" {
		t.Fatalf("DLPScanViews found %q in a URL-safe base64 custom match %s, want project marker", hit, encoded)
	}
}

// For ASCII text a '-' or '_' is always the last character of a quartet, so
// the standard scan loses only the byte encoded there. That still splits a
// secret that has '~', '>' or '?' at that position.
func TestDLPScanViewsURLSafeBase64SplitInsideASCIISecret(t *testing.T) {
	cfg := allPatterns()

	encoded := urlSafeOnly(t, "mongodb+srv://app:pw~pw~pw~@db.example.net")
	if hit := DLPScanViews("echo "+encoded, cfg); hit != "MongoDB SRV URI" {
		t.Fatalf("DLPScanViews found %q in a URL-safe base64 secret %s, want MongoDB SRV URI", hit, encoded)
	}
}

// '-' and '_' are common in plain text, so a URL-safe token glued to such a
// prefix is matched together with it. The prefixes cover each length mod 4.
func TestDLPScanViewsURLSafeBase64AfterAGluedPrefix(t *testing.T) {
	cfg := allPatterns()
	custom := &DLPConfig{Custom: []DLPCustom{{Name: "project marker", Re: "internal-project-*"}}}

	aws := urlSafeOnly(t, "\U0001F511 AKIAIOSFODNN7EXAMPLE")
	marker := urlSafeOnly(t, "\U0001F511 internal-project-falcon")
	for _, prefix := range []string{"x_", "secret-", "-d", "a_b-"} {
		if hit := DLPScanViews("echo "+prefix+aws, cfg); hit != "AWS access key" {
			t.Errorf("DLPScanViews found %q in %s%s, want AWS access key", hit, prefix, aws)
		}
		if hit := DLPScanViews("curl "+prefix+marker, custom); hit != "project marker" {
			t.Errorf("DLPScanViews found %q in %s%s, want project marker", hit, prefix, marker)
		}
	}
}

// The URL-safe pass also decodes each token from later offsets. Those
// decodings must not sit between two adjacent tokens in the view, or a
// pattern that spans the tokens stops matching. The first token here has a
// printable decoding from its third character.
func TestDLPScanViewsURLSafeTokensStayAdjacent(t *testing.T) {
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "cross-token", Re: "alpha marker\nbeta marker"}}}

	first := urlSafeOnly(t, "\U0001F511 eddfggwgd alpha marker")
	second := urlSafeOnly(t, "beta marker ???")
	if hit := DLPScanViews("curl "+first+" "+second, cfg); hit != "cross-token" {
		t.Fatalf("DLPScanViews found %q across %s %s, want cross-token", hit, first, second)
	}
}

// A prefix glued to only one token of a spanning pair puts the two tokens on
// different alignments. The prefixes are shorter than one quartet: a longer
// one leaves bytes in front of the second token's text, as any glued prefix
// does for the standard alphabet.
func TestDLPScanViewsURLSafePairWithOneGluedPrefix(t *testing.T) {
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "cross-token", Re: "alpha marker\nbeta marker"}}}

	first := urlSafeOnly(t, "\U0001F511 eddfggwgd alpha marker")
	second := urlSafeOnly(t, "beta marker ???")
	for _, prefix := range []string{"_", "x_", "-d"} {
		for _, text := range []string{prefix + first + " " + second, first + " " + prefix + second} {
			if hit := DLPScanViews("curl "+text, cfg); hit != "cross-token" {
				t.Errorf("DLPScanViews found %q across %s, want cross-token", hit, text)
			}
		}
	}
}

func TestDLPScanViewsStandardBase64AfterAnUnderscore(t *testing.T) {
	cfg := allPatterns()

	// "_" and "-" are URL-safe base64 characters, but a standard token glued
	// to one must still decode from its own start.
	encoded := "QUtJQUlPU0ZPRE5ON0VYQU1QTEU="
	for _, text := range []string{"x_" + encoded, "secret-" + encoded} {
		if hit := DLPScanViews(text, cfg); hit != "AWS access key" {
			t.Errorf("DLPScanViews found %q in %q, want AWS access key", hit, text)
		}
	}
}

func TestDLPScanViewsStillIgnoresOrdinaryText(t *testing.T) {
	cfg := allPatterns()

	clean := []string{
		"git show 4f8d3a2b1c9e7f6a5b4c3d2e1f0a9b8c7d6e5f4a",
		"id = 550e8400-e29b-41d4-a716-446655440000",
		"const averyLongIdentifierNameThatGoesOnAndOn = 1",
		"npm install @solongate/agent-security --save-exact",
	}
	for _, text := range clean {
		if hit := DLPScanViews(text, cfg); hit != "" {
			t.Errorf("DLPScanViews reported %q in ordinary text %q", hit, text)
		}
	}
}

func TestDLPScanViewsNilConfigFindsNothing(t *testing.T) {
	if hit := DLPScanViews(`printf AKIA""IOSFODNN7EXAMPLE`, nil); hit != "" {
		t.Errorf("a nil config reported %q from the multi-view scan", hit)
	}
}

func TestDLPHitRankOrdersByTheEnabledList(t *testing.T) {
	cfg := allPatterns()
	names := DLPPatternNames()
	first, last := names[0], names[len(names)-1]
	if DLPHitRank(first, cfg) >= DLPHitRank(last, cfg) {
		t.Errorf("rank of %q (%d) must sort before %q (%d)",
			first, DLPHitRank(first, cfg), last, DLPHitRank(last, cfg))
	}
	if DLPHitRank("not a pattern", cfg) < DLPHitRank(last, cfg) {
		t.Error("an unknown name must rank after every known one")
	}
}

func TestGlobToRegexp(t *testing.T) {

	cases := []struct {
		glob, text string
		match      bool
	}{
		{"*.env", "config.env", true},
		{"*.env", "config.env.example", true},
		{"*.env", ".env", true},
		{"*.env", "config.yaml", false},
		{"secret*", "secrets.txt", true},
		{"secret*", "my-secret.txt", true},
		{"secret*", "public.txt", false},
		{"*", "anything at all", true},
		{"*key*", "my_KEY_file", true},

		{"**.env", "config.env", true},
		{"a***b", "aXXXb", true},

		{"a.b", "a.b", true},
		{"a.b", "axb", false},
		{"cost(+)", "cost(+)", true},
	}
	for _, c := range cases {
		re, err := GlobToRegexp(c.glob)
		if err != nil {
			t.Errorf("GlobToRegexp(%q): %v", c.glob, err)
			continue
		}
		if got := re.MatchString(c.text); got != c.match {
			t.Errorf("GlobToRegexp(%q).MatchString(%q)=%v, want %v (pattern: %s)",
				c.glob, c.text, got, c.match, re.String())
		}
	}
}

func TestGlobToRegexpRejectsEmpty(t *testing.T) {
	for _, glob := range []string{"", "   ", "	"} {
		re, err := GlobToRegexp(glob)
		if err == nil || re != nil {
			t.Fatalf("GlobToRegexp(%q) = (%v, %v), want error", glob, re, err)
		}
	}
	// Empty custom Re must not match-everything via DLPScan (#276).
	cfg := &DLPConfig{Custom: []DLPCustom{{Name: "bad", Re: ""}}}
	if hit := DLPScan("any text at all", cfg); hit != "" {
		t.Fatalf("DLPScan with empty custom Re hit %q, want no hit", hit)
	}
}
