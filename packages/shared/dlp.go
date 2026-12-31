// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package shared

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"regexp"
	"strings"
)

var dlpPatterns = []struct {
	Name string
	Re   *regexp.Regexp
}{
	{"AWS access key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"Private key block", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?s:.*?)-----END [A-Z ]*PRIVATE KEY-----|-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"Anthropic key", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`)},
	{"GitHub token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)},
	{"GitHub fine-grained PAT", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`)},
	{"GitLab token", regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`)},
	{"Slack token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
	{"Stripe key", regexp.MustCompile(`[sr]k_(live|test)_[A-Za-z0-9]{20,}`)},
	{"SendGrid key", regexp.MustCompile(`SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`)},
	{"Twilio key", regexp.MustCompile(`SK[0-9a-fA-F]{32}`)},
	{"npm token", regexp.MustCompile(`npm_[A-Za-z0-9]{36}`)},
	{"JWT", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"Bearer token", regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._-]{20,}`)},

	{"Google API key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"Slack webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/_+-]{40,}`)},
	{"Twilio account SID", regexp.MustCompile(`AC[0-9a-fA-F]{32}`)},
	{"Mailgun key", regexp.MustCompile(`key-[0-9a-f]{32}`)},
	{"Mailchimp key", regexp.MustCompile(`[0-9a-f]{32}-us[0-9]{1,2}`)},
	{"DigitalOcean token", regexp.MustCompile(`dop_v1_[0-9a-f]{64}`)},
	{"Databricks token", regexp.MustCompile(`dapi[0-9a-f]{32}`)},
	{"Shopify token", regexp.MustCompile(`shp(at|ca|pa|ss)_[0-9a-fA-F]{32}`)},
	{"Square token", regexp.MustCompile(`sq0(atp|csp)-[0-9A-Za-z_-]{22,43}`)},
	{"Telegram bot token", regexp.MustCompile(`[0-9]{8,10}:AA[0-9A-Za-z_-]{33}`)},
	{"Postman key", regexp.MustCompile(`PMAK-[0-9a-f]{24}-[0-9a-f]{34}`)},
	{"Doppler token", regexp.MustCompile(`dp\.(pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}`)},
	{"HashiCorp Vault token", regexp.MustCompile(`hvs\.[A-Za-z0-9_-]{24,}`)},
	{"New Relic key", regexp.MustCompile(`NRAK-[A-Z0-9]{27}`)},
	{"Grafana token", regexp.MustCompile(`glc_[A-Za-z0-9+/=_-]{32,}`)},
	{"Razorpay key", regexp.MustCompile(`rzp_(live|test)_[0-9A-Za-z]{14}`)},
	{"Linear key", regexp.MustCompile(`lin_api_[0-9A-Za-z]{40,}`)},
	{"Figma token", regexp.MustCompile(`figd_[0-9A-Za-z_-]{40,}`)},
	{"Atlassian token", regexp.MustCompile(`ATATT3[0-9A-Za-z_=.-]{20,}`)},

	{"Google OAuth token", regexp.MustCompile(`ya29\.[0-9A-Za-z_-]{50,}`)},
	{"Google OAuth refresh", regexp.MustCompile(`1//0[0-9A-Za-z_-]{30,}`)},
	{"Alibaba access key", regexp.MustCompile(`LTAI[0-9A-Za-z]{20}`)},
	{"Tencent secret id", regexp.MustCompile(`AKID[0-9A-Za-z]{13,40}`)},
	{"Hugging Face token", regexp.MustCompile(`hf_[0-9A-Za-z]{34,}`)},
	{"Replicate token", regexp.MustCompile(`r8_[0-9A-Za-z]{37,}`)},
	{"Groq key", regexp.MustCompile(`gsk_[0-9A-Za-z]{48,}`)},
	{"OpenRouter key", regexp.MustCompile(`sk-or-v1-[0-9a-f]{64}`)},
	{"OpenAI key", regexp.MustCompile(`sk-(proj-)?[A-Za-z0-9_-]{20,}`)},
	{"Perplexity key", regexp.MustCompile(`pplx-[0-9A-Za-z]{40,}`)},
	{"xAI key", regexp.MustCompile(`xai-[0-9A-Za-z]{40,}`)},
	{"LangSmith key", regexp.MustCompile(`lsv2_(pt|sk)_[0-9a-f]{32}_[0-9a-f]{10}`)},
	{"Stripe webhook secret", regexp.MustCompile(`whsec_[0-9A-Za-z]{32,}`)},
	{"Plaid token", regexp.MustCompile(`access-(sandbox|development|production)-[0-9a-f-]{36}`)},
	{"Braintree token", regexp.MustCompile(`access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`)},
	{"Discord bot token", regexp.MustCompile(`[MNO][0-9A-Za-z_-]{23}\.[0-9A-Za-z_-]{6}\.[0-9A-Za-z_-]{27}`)},
	{"Discord webhook", regexp.MustCompile(`https://discord(app)?\.com/api/webhooks/[0-9]{17,20}/[0-9A-Za-z_-]{60,}`)},
	{"Slack app token", regexp.MustCompile(`xapp-[0-9]-[0-9A-Za-z]+-[0-9]+-[0-9a-f]+`)},
	{"Sentry DSN", regexp.MustCompile(`https://[0-9a-f]{32}@[0-9a-z.-]+sentry\.io/[0-9]+`)},
	{"Supabase token", regexp.MustCompile(`sbp_[0-9a-f]{40}`)},
	{"PlanetScale token", regexp.MustCompile(`pscale_tkn_[0-9A-Za-z._-]{32,}`)},
	{"PlanetScale password", regexp.MustCompile(`pscale_pw_[0-9A-Za-z._-]{32,}`)},
	{"Airtable token", regexp.MustCompile(`pat[0-9A-Za-z]{14}\.[0-9a-f]{64}`)},
	{"Cloudinary URL", regexp.MustCompile(`cloudinary://[0-9]{12,}:[0-9A-Za-z_-]{20,}@[0-9a-z-]+`)},
	{"MongoDB SRV URI", regexp.MustCompile(`mongodb\+srv://[^\s:@]+:[^\s:@]+@[0-9a-z.-]+`)},
	{"Terraform Cloud token", regexp.MustCompile(`[0-9A-Za-z]{14}\.atlasv1\.[0-9A-Za-z_-]{60,}`)},
	{"PyPI token", regexp.MustCompile(`pypi-AgEIcHlwaS[0-9A-Za-z_-]{50,}`)},
	{"RubyGems key", regexp.MustCompile(`rubygems_[0-9a-f]{48}`)},
	{"NuGet key", regexp.MustCompile(`oy2[a-z0-9]{43}`)},
	{"Docker Hub token", regexp.MustCompile(`dckr_pat_[0-9A-Za-z_-]{27,}`)},
	{"Notion token", regexp.MustCompile(`ntn_[0-9A-Za-z]{40,}`)},
	{"Dropbox token", regexp.MustCompile(`sl\.[0-9A-Za-z_-]{130,}`)},
	{"Sentry auth token", regexp.MustCompile(`sntrys_[0-9A-Za-z_=+/-]{40,}`)},
	{"Contentful token", regexp.MustCompile(`CFPAT-[0-9A-Za-z_-]{40,}`)},
	{"Typeform token", regexp.MustCompile(`tfp_[0-9A-Za-z_-]{40,}`)},
	{"Pinecone key", regexp.MustCompile(`pcsk_[0-9A-Za-z_-]{40,}`)},
	{"WooCommerce key", regexp.MustCompile(`c[ks]_[0-9a-f]{40}`)},
	{"PostHog key", regexp.MustCompile(`ph[cs]_[0-9A-Za-z]{40,}`)},
}

func DLPPatternCount() int { return len(dlpPatterns) }

func DLPPatternNames() []string {
	out := make([]string, 0, len(dlpPatterns))
	for _, p := range dlpPatterns {
		out = append(out, p.Name)
	}
	return out
}

func DLPPatternAt(i int) (string, *regexp.Regexp) {
	if i < 0 || i >= len(dlpPatterns) {
		return "", nil
	}
	return dlpPatterns[i].Name, dlpPatterns[i].Re
}

func DLPPatternIndex(name string) int {
	for i := range dlpPatterns {
		if dlpPatterns[i].Name == name {
			return i
		}
	}
	return -1
}

var RedactedMarker = regexp.MustCompile(`\[REDACTED:[^\]]*\]`)

var GlobStarRun = regexp.MustCompile(`\*{2,}`)

func DLPScan(text string, cfg *DLPConfig) string {
	if cfg == nil || text == "" {
		return ""
	}
	text = RedactedMarker.ReplaceAllString(text, "")

	enabled := make(map[string]bool, len(cfg.Patterns))
	for _, n := range cfg.Patterns {
		enabled[n] = true
	}
	for _, p := range dlpPatterns {
		if enabled[p.Name] && p.Re.MatchString(text) {
			return p.Name
		}
	}
	for _, c := range cfg.Custom {
		re, err := GlobToRegexp(c.Re)
		if err != nil {
			continue
		}
		if re.MatchString(text) {
			if c.Name != "" {
				return c.Name
			}
			return "custom pattern"
		}
	}
	return ""
}

func GlobToRegexp(glob string) (*regexp.Regexp, error) {
	if strings.TrimSpace(glob) == "" {
		// Empty globs would compile to "(?i)" and match every string (#276).
		return nil, fmt.Errorf("empty DLP custom pattern")
	}
	var b strings.Builder
	b.WriteString("(?i)")
	for _, r := range GlobStarRun.ReplaceAllString(glob, "*") {
		if r == '*' {
			b.WriteString(`\S*`)
			continue
		}
		b.WriteString(regexp.QuoteMeta(string(r)))
	}
	return regexp.Compile(b.String())
}

var (
	reShellQuoteChars = regexp.MustCompile("[`'\"\\\\]")

	reB64Token = regexp.MustCompile(`[A-Za-z0-9+/]{12,}={0,2}`)

	// URL-safe base64 (RFC 4648 section 5) uses '-' and '_' where the
	// standard alphabet uses '+' and '/'. The standard scan splits such a
	// token at each '-' or '_'. The byte encoded there is dropped, so a match
	// that spans it is missed, and when the split falls mid-quartet (which
	// non-ASCII input causes) the rest decodes to noise. Tokens without '-'
	// or '_' are left to the standard scan.
	reB64URLToken = regexp.MustCompile(`[A-Za-z0-9_-]{12,}={0,2}`)
)

// dlpB64Alphabets lists the base64 alphabets DLP decodes, in scan order.
// The standard pass decodes each token from its own start, so it keeps
// finding a standard token glued to a '-' or '_'. The URL-safe pass also
// decodes from the next three characters: '-' and '_' are common in plain
// text, so a URL-safe token glued to a prefix such as "x_" or "secret-" is
// matched together with that prefix and would otherwise decode out of
// alignment.
var dlpB64Alphabets = []struct {
	re       *regexp.Regexp
	enc      *base64.Encoding
	needsAny string
	shifts   int
}{
	{reB64Token, base64.RawStdEncoding, "", 1},
	{reB64URLToken, base64.RawURLEncoding, "-_", 4},
}

// dlpB64Decodings returns the printable decodings of tok for one alphabet,
// one per starting offset the alphabet allows.
func dlpB64Decodings(tok string, enc *base64.Encoding, shifts int) [][]byte {
	var out [][]byte
	for shift := 0; shift < shifts && len(tok)-shift >= 12; shift++ {
		decoded := dlpB64DecodeWith(tok[shift:], enc)
		if len(decoded) > 0 && hasPrintableRun(decoded, 8) {
			out = append(out, decoded)
		}
	}
	return out
}

const (
	dlpPEMSeekBegin = iota
	dlpPEMBeginType
	dlpPEMBeginDelimiter
	dlpPEMBody
	dlpPEMEndType
	dlpPEMEndDelimiter
)

const (
	dlpPEMBeginPrefix = "-----BEGIN "
	dlpPEMEndPrefix   = "-----END "
	dlpPEMKeySuffix   = "PRIVATE KEY"
	dlpPEMDelimiter   = "-----"
)

// dlpPEMMatcher recognizes a private-key block across decoded base64 tokens
// without retaining its potentially large body.
type dlpPEMMatcher struct {
	state        int
	beginWindow  []byte
	endWindow    []byte
	suffixWindow []byte
	delimiterLen int
	found        bool
}

func newDLPPEMMatcher() dlpPEMMatcher {
	return dlpPEMMatcher{
		beginWindow:  make([]byte, 0, len(dlpPEMBeginPrefix)),
		endWindow:    make([]byte, 0, len(dlpPEMEndPrefix)),
		suffixWindow: make([]byte, 0, len(dlpPEMKeySuffix)),
	}
}

func appendDLPWindow(window []byte, b byte) []byte {
	if len(window) == cap(window) {
		copy(window, window[1:])
		window[len(window)-1] = b
		return window
	}
	return append(window, b)
}

func dlpWindowEquals(window []byte, pattern string) bool {
	if len(window) != len(pattern) {
		return false
	}
	for i, b := range window {
		if b != pattern[i] {
			return false
		}
	}
	return true
}

func dlpPEMNameByte(b byte) bool {
	return b == ' ' || b >= 'A' && b <= 'Z'
}

func (m *dlpPEMMatcher) feed(data []byte) bool {
	if m.found {
		return true
	}
	for _, b := range data {
		for again := true; again; {
			again = false
			switch m.state {
			case dlpPEMSeekBegin:
				m.beginWindow = appendDLPWindow(m.beginWindow, b)
				if dlpWindowEquals(m.beginWindow, dlpPEMBeginPrefix) {
					m.state = dlpPEMBeginType
					m.beginWindow = m.beginWindow[:0]
					m.suffixWindow = m.suffixWindow[:0]
				}
			case dlpPEMBeginType:
				if !dlpPEMNameByte(b) {
					m.state = dlpPEMSeekBegin
					m.beginWindow = m.beginWindow[:0]
					m.suffixWindow = m.suffixWindow[:0]
					again = true
					continue
				}
				m.suffixWindow = appendDLPWindow(m.suffixWindow, b)
				if dlpWindowEquals(m.suffixWindow, dlpPEMKeySuffix) {
					m.state = dlpPEMBeginDelimiter
					m.delimiterLen = 0
				}
			case dlpPEMBeginDelimiter:
				if b != '-' {
					m.state = dlpPEMSeekBegin
					m.beginWindow = m.beginWindow[:0]
					m.suffixWindow = m.suffixWindow[:0]
					again = true
					continue
				}
				m.delimiterLen++
				if m.delimiterLen == len(dlpPEMDelimiter) {
					m.state = dlpPEMBody
					m.endWindow = m.endWindow[:0]
				}
			case dlpPEMBody:
				m.endWindow = appendDLPWindow(m.endWindow, b)
				if dlpWindowEquals(m.endWindow, dlpPEMEndPrefix) {
					m.state = dlpPEMEndType
					m.endWindow = m.endWindow[:0]
					m.suffixWindow = m.suffixWindow[:0]
				}
			case dlpPEMEndType:
				if !dlpPEMNameByte(b) {
					m.state = dlpPEMBody
					m.endWindow = m.endWindow[:0]
					m.suffixWindow = m.suffixWindow[:0]
					again = true
					continue
				}
				m.suffixWindow = appendDLPWindow(m.suffixWindow, b)
				if dlpWindowEquals(m.suffixWindow, dlpPEMKeySuffix) {
					m.state = dlpPEMEndDelimiter
					m.delimiterLen = 0
				}
			case dlpPEMEndDelimiter:
				if b != '-' {
					m.state = dlpPEMBody
					m.endWindow = m.endWindow[:0]
					m.suffixWindow = m.suffixWindow[:0]
					again = true
					continue
				}
				m.delimiterLen++
				if m.delimiterLen == len(dlpPEMDelimiter) {
					m.found = true
					return true
				}
			}
		}
	}
	return false
}

func dlpB64Decode(tok string) []byte {
	return dlpB64DecodeWith(tok, base64.RawStdEncoding)
}

func dlpB64DecodeWith(tok string, enc *base64.Encoding) []byte {
	s := strings.TrimRight(tok, "=")

	if len(s)%4 == 1 {
		s = s[:len(s)-1]
	}
	b, err := enc.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

func longestPrintableRun(b []byte) int {
	longest, run := 0, 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			run++
			longest = max(longest, run)
			continue
		}
		run = 0
	}
	return longest
}

func hasPrintableRun(b []byte, n int) bool {
	run := 0
	for _, c := range b {
		if c >= 0x20 && c <= 0x7e {
			run++
			if run >= n {
				return true
			}
			continue
		}
		run = 0
	}
	return false
}

// decodedBase64Reader streams printable decoded tokens as a newline-separated
// view, retaining at most one decoded token at a time. Each token appears
// once, so adjacent tokens stay adjacent and a pattern can match across them.
// By default every token is decoded from its own start. With bestShift, a
// token is decoded from the offset its alphabet allows that gives the longest
// printable run, which puts each token on its own alignment when a prefix is
// glued to some tokens and not others.
type decodedBase64Reader struct {
	sources         []string
	bestShift       bool
	alphabet        int
	source          int
	offset          int
	current         []byte
	trailingNewline bool
}

func (r *decodedBase64Reader) nextToken() []byte {
	for r.alphabet < len(dlpB64Alphabets) {
		if r.source >= len(r.sources) {
			r.alphabet++
			r.source = 0
			r.offset = 0
			continue
		}
		alphabet := dlpB64Alphabets[r.alphabet]
		src := r.sources[r.source]
		if r.offset >= len(src) {
			r.source++
			r.offset = 0
			continue
		}
		loc := alphabet.re.FindStringIndex(src[r.offset:])
		if loc == nil {
			r.source++
			r.offset = 0
			continue
		}
		start, end := r.offset+loc[0], r.offset+loc[1]
		r.offset = end
		tok := src[start:end]
		if alphabet.needsAny != "" && !strings.ContainsAny(tok, alphabet.needsAny) {
			continue
		}
		shifts := 1
		if r.bestShift {
			shifts = alphabet.shifts
		}
		var best []byte
		bestRun := 7
		for shift := 0; shift < shifts && len(tok)-shift >= 12; shift++ {
			decoded := dlpB64DecodeWith(tok[shift:], alphabet.enc)
			if run := longestPrintableRun(decoded); run > bestRun {
				best, bestRun = decoded, run
			}
		}
		if best != nil {
			return best
		}
	}
	return nil
}

// dlpMatchDecodedViews runs re over the view that decodes each token from its
// own start, then over the view that decodes each token from its most
// printable offset.
func dlpMatchDecodedViews(re *regexp.Regexp, sources []string) bool {
	if re.MatchReader(bufio.NewReader(&decodedBase64Reader{sources: sources})) {
		return true
	}
	return re.MatchReader(bufio.NewReader(&decodedBase64Reader{sources: sources, bestShift: true}))
}

func (r *decodedBase64Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.trailingNewline {
		p[0] = '\n'
		r.trailingNewline = false
		return 1, nil
	}
	if len(r.current) > 0 {
		n := copy(p, r.current)
		r.current = r.current[n:]
		if len(r.current) == 0 {
			r.trailingNewline = true
		}
		return n, nil
	}
	next := r.nextToken()
	if next == nil {
		return 0, io.EOF
	}
	r.current = next
	return r.Read(p)
}

func dlpPatternCanMatchAcrossDecodedTokens(re *regexp.Regexp) bool {
	pattern := re.String()
	return strings.Contains(pattern, `\s`) || strings.Contains(pattern, `(?s:`) || strings.Contains(pattern, `\n`)
}

func DLPScanViews(text string, cfg *DLPConfig) string {
	if cfg == nil || text == "" {
		return ""
	}

	text = RedactedMarker.ReplaceAllString(text, "")
	best, bestRank := "", -1
	consider := func(hit string) {
		if hit == "" {
			return
		}
		if rank := DLPHitRank(hit, cfg); bestRank < 0 || rank < bestRank {
			best, bestRank = hit, rank
		}
	}
	consider(DLPScan(text, cfg))

	dequoted := reShellQuoteChars.ReplaceAllString(text, "")
	if dequoted != text {
		consider(DLPScan(dequoted, cfg))
	}
	customSources := []string{text}
	if dequoted != text {
		customSources = append(customSources, dequoted)
	}
	for _, c := range cfg.Custom {
		re, err := GlobToRegexp(c.Re)
		if err != nil {
			continue
		}
		if dlpMatchDecodedViews(re, customSources) {
			name := c.Name
			if name == "" {
				name = "custom pattern"
			}
			consider(name)
		}
	}
	enabled := make(map[string]bool, len(cfg.Patterns))
	for _, name := range cfg.Patterns {
		enabled[name] = true
	}
	for _, pattern := range dlpPatterns {
		if !enabled[pattern.Name] || !dlpPatternCanMatchAcrossDecodedTokens(pattern.Re) {
			continue
		}
		if dlpMatchDecodedViews(pattern.Re, customSources) {
			consider(pattern.Name)
		}
	}

	pemMatcher := newDLPPEMMatcher()
	scanBase64 := func(src string) {
		for _, alphabet := range dlpB64Alphabets {
			for offset := 0; offset < len(src); {
				loc := alphabet.re.FindStringIndex(src[offset:])
				if loc == nil {
					break
				}
				start, end := offset+loc[0], offset+loc[1]
				offset = end
				tok := src[start:end]
				if alphabet.needsAny != "" && !strings.ContainsAny(tok, alphabet.needsAny) {
					continue
				}
				for _, decoded := range dlpB64Decodings(tok, alphabet.enc, alphabet.shifts) {
					consider(DLPScan(string(decoded), cfg))
					pemMatcher.feed(decoded)
					pemMatcher.feed([]byte{'\n'})
				}
			}
		}
	}
	scanBase64(text)
	if dequoted != text {
		scanBase64(dequoted)
	}
	if pemMatcher.found {
		for _, pattern := range cfg.Patterns {
			if pattern == "Private key block" {
				consider(pattern)
				break
			}
		}
	}
	return best
}

func DLPHitRank(name string, cfg *DLPConfig) int {
	if i := DLPPatternIndex(name); i >= 0 {
		return i
	}
	if cfg == nil {
		return DLPPatternCount()
	}
	for i, c := range cfg.Custom {
		n := c.Name
		if n == "" {
			n = "custom pattern"
		}
		if n == name {
			return DLPPatternCount() + i
		}
	}
	return DLPPatternCount() + len(cfg.Custom)
}
