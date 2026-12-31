// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package panels

import (
	"strings"
	"testing"

	"github.com/solongate/agent-security/packages/core/client"
	"github.com/solongate/agent-security/packages/tui"
)

func TestDLPPanelKeepsARegexARegex(t *testing.T) {
	regex := client.CustomPattern{Name: "acme", Re: `ACME-\d{12}`, Regex: true}
	glob := client.CustomPattern{Name: "word", Re: "*SECRET*"}

	edit := func(p *DLP, i int, value string) {
		p.sel = len(p.available) + i
		p.key(dlpKeyMsg("e"))
		p.input.SetValue(value)
		p.editKey(dlpKeyMsg("enter"))
	}
	fresh := func(t *testing.T) *DLP {
		p := newDLPWithDraft(t)
		var l client.SecurityLayers
		l.DLP.Custom = []client.CustomPattern{regex, glob}
		p.adoptServer(l)
		return p
	}

	t.Run("editing", func(t *testing.T) {
		p := fresh(t)
		edit(p, 0, `ACME-\d{16} `)
		edit(p, 1, " *TOKEN* ")
		want := []client.CustomPattern{
			{Name: "acme", Re: `ACME-\d{16} `, Regex: true},
			{Name: "word", Re: "*TOKEN*"},
		}
		if got := p.dlp.DLP.Custom; got[0] != want[0] || got[1] != want[1] {
			t.Errorf("Custom = %+v, want %+v", got, want)
		}
	})

	t.Run("a pattern added after editing a regex is a glob", func(t *testing.T) {
		p := fresh(t)
		edit(p, 0, regex.Re)
		p.key(dlpKeyMsg("a"))
		p.input.SetValue("new")
		p.editKey(dlpKeyMsg("enter"))
		p.input.SetValue("*new*")
		p.editKey(dlpKeyMsg("enter"))
		if got := p.dlp.DLP.Custom[2]; got != (client.CustomPattern{Name: "new", Re: "*new*"}) {
			t.Errorf("added %+v, want a glob", got)
		}
	})

	t.Run("a regex the guard would skip is not accepted", func(t *testing.T) {
		for _, bad := range []string{"(foo", "a*"} {
			p := fresh(t)
			edit(p, 0, bad)
			if p.dlp.DLP.Custom[0] != regex || p.dirty {
				t.Errorf("%q: Custom[0] = %+v, dirty = %v, want no change", bad, p.dlp.DLP.Custom[0], p.dirty)
			}
			if p.adding != dlpAddRe || !strings.HasPrefix(p.status, "✗") {
				t.Errorf("%q: adding = %q, status = %q, want the input open and an error", bad, p.adding, p.status)
			}
			p.editKey(dlpKeyMsg("esc"))
			if p.status != "" {
				t.Errorf("%q: status = %q after esc, want it cleared", bad, p.status)
			}
		}
	})

	t.Run("the kinds look different", func(t *testing.T) {
		p := fresh(t)
		p.sel = len(p.available)
		ctx := tui.PanelContext{Cols: 200, Rows: 60, Focused: true}
		if out := p.View(ctx); !strings.Contains(out, regex.Re) || !strings.Contains(out, "regex ") {
			t.Errorf("list does not mark the regex:\n%s", out)
		}
		p.key(dlpKeyMsg("e"))
		if out := p.View(ctx); !strings.Contains(out, "(regex)") || strings.Contains(out, "(glob") {
			t.Errorf("the edit prompt does not say regex:\n%s", out)
		}
	})
}
