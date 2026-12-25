// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package policy

import (
	"regexp"
	"testing"
)

func FuzzMatchGlob(f *testing.F) {
	for _, seed := range []struct{ str, pattern string }{
		{"a.txt", "*"},
		{"/etc/shadow", "/etc/*"},
		{"a***b", "a***b"},
		{"", ""},
		{"ABC", "abc"},
	} {
		f.Add(seed.str, seed.pattern)
	}
	f.Fuzz(func(t *testing.T, str, pattern string) {
		MatchGlob(str, pattern)
	})
}

func FuzzMatchPathGlob(f *testing.F) {
	for _, seed := range []struct{ path, pattern string }{
		{"/home/u/.env", "*.env"},
		{"/etc/shadow", "/etc/*"},
		{`C:\Users\u\.ssh\id_rsa`, `**\.ssh\*`},
		{"/a/b(1)/c[2]", "/a/b(?)/c[*]"},
		{"", ""},
	} {
		f.Add(seed.path, seed.pattern)
	}
	f.Fuzz(func(t *testing.T, path, pattern string) {
		// MatchPathGlob treats a pattern that does not compile as "no match",
		// which would silently disable a deny rule, so look for that here.
		if pathRegexFor(pattern) == nil {
			t.Errorf("pattern %q gives an invalid regex: %s", pattern, PathPatternRegex(pattern))
		}
		MatchPathGlob(path, pattern)

		// The cache is never evicted and would grow with every generated pattern.
		pathRegexMu.Lock()
		delete(pathRegexCache, pattern)
		pathRegexMu.Unlock()
	})
}

func FuzzListGlobToRegex(f *testing.F) {
	for _, seed := range []struct{ a, b string }{
		{"*.env", "id_rsa"},
		{"https://example.com/*", "file?.txt"},
		{"a***b", "a|b"},
		{"[x](y){1}", `C:\*`},
		{"", ""},
	} {
		f.Add(seed.a, seed.b)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		re := ListGlobToRegex([]string{a, b})
		if _, err := regexp.Compile(re); err != nil {
			t.Errorf("patterns %q, %q give an invalid regex: %v", a, b, err)
		}
	})
}

func FuzzNormalizeShellCommand(f *testing.F) {
	for _, seed := range []string{
		"",
		"cat .env",
		`a=.en; cat ${a}v`,
		`cat .e""nv`,
		"a=1; b=${a}; echo $b",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		NormalizeShellCommand(cmd)
	})
}
