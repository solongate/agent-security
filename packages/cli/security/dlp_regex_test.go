// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package security

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/solongate/agent-security/packages/cli/cliutil"
	"github.com/solongate/agent-security/packages/core/client"
	"github.com/solongate/agent-security/packages/shared"
)

// The policy file is read back with the guard's type and scanned with the
// guard's scanner, so this covers everything between the flag and the refusal.
func TestAddCustomRegexReachesTheGuard(t *testing.T) {
	newHome(t)
	c := client.New()
	ctx := context.Background()
	run := func(args ...string) string {
		t.Helper()
		var code int
		var err error
		out := captureOutput(t, func() { code, err = RunDLP(ctx, c, cliutil.Parse(args)) })
		if code != 0 || err != nil {
			t.Fatalf("RunDLP(%v) = (%d, %v), want (0, nil): %s", args, code, err, out)
		}
		return out
	}
	// A glob stored earlier, by the TUI or an older version.
	cur, err := c.Settings.GetSecurityLayers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cur.Layers.DLP.Custom = []client.CustomPattern{{Name: "word", Re: "*COMPANYSECRET*"}}
	if _, err := c.Settings.SetSecurityLayers(ctx, cur.Layers); err != nil {
		t.Fatal(err)
	}

	run("add-custom", "--name", "acme", "--re", `ACME-[0-9]{12}`)
	// Each mode stores the patterns under another key, and each switch is a
	// full load and save.
	run("mode", "detect")
	run("mode", "redact")
	run("mode", "off")
	run("mode", "block")
	run("enable", "JWT")

	b, err := os.ReadFile(client.PolicyPath())
	if err != nil {
		t.Fatal(err)
	}
	var file shared.PolicyCache
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	if file.Security == nil || file.Security.DLPBlock == nil {
		t.Fatalf("no dlpBlock in %s", b)
	}
	for text, want := range map[string]string{
		`{"command":"echo ACME-123456789012"}`: "acme",
		`{"command":"echo ACME-12345"}`:        "",
		`{"command":"echo my-companysecret"}`:  "word",
	} {
		if got := shared.DLPScanViews(text, file.Security.DLPBlock); got != want {
			t.Errorf("the guard's scan of %s = %q, want %q", text, got, want)
		}
	}
	if n := bytes.Count(b, []byte(`"regex"`)); n != 1 {
		t.Errorf("policy file has %d regex fields, want 1, on the regex only:\n%s", n, b)
	}

	out := run("show")
	if !strings.Contains(out, "ACME-[0-9]{12}  (regex)") || !strings.Contains(out, "*COMPANYSECRET*  (glob, ") {
		t.Errorf("show does not tell the kinds apart:\n%s", out)
	}
}

func TestAddCustomRejectsARegexTheGuardWouldSkip(t *testing.T) {
	newHome(t)
	c := client.New()
	ctx := context.Background()
	for _, re := range []string{"   ", "(foo", "*COMPANYSECRET*", "a*", "^$", `\b`, `(?=x)y`} {
		var code int
		var err error
		out := captureOutput(t, func() {
			code, err = RunDLP(ctx, c, cliutil.Parse([]string{"add-custom", "--name", "bad", "--re", re}))
		})
		if code != 1 || err != nil {
			t.Errorf("add-custom --re %q = (%d, %v), want (1, nil)", re, code, err)
		}
		if !strings.Contains(out, "Invalid --re") {
			t.Errorf("add-custom --re %q printed %q, want it to say why", re, out)
		}
		if _, err := os.Stat(client.PolicyPath()); !os.IsNotExist(err) {
			t.Fatalf("add-custom --re %q wrote a policy file (stat: %v)", re, err)
		}
	}
}

func TestAddCustomSaysWhatAnchorsMean(t *testing.T) {
	newHome(t)
	c := client.New()
	for re, want := range map[string]bool{`^sk-[a-zA-Z0-9]{32}$`: true, `sk-[a-zA-Z0-9]{32}`: false} {
		out := captureOutput(t, func() {
			_, _ = RunDLP(context.Background(), c, cliutil.Parse([]string{"add-custom", "--name", "k", "--re", re}))
		})
		if got := strings.Contains(out, "Note: ^ and $"); got != want {
			t.Errorf("add-custom --re %q: note shown = %v, want %v:\n%s", re, got, want, out)
		}
	}
}
