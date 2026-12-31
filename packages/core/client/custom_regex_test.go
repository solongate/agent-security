// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package client

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/solongate/agent-security/packages/shared"
)

func TestCustomPatternKindSurvivesTheStore(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ctx := context.Background()
	c := New()
	want := []CustomPattern{{Name: "r", Re: `ACME-\d{12}`, Regex: true}, {Name: "g", Re: "*SECRET*"}}
	for _, mode := range []LayerMode{LayerOff, LayerDetect, LayerRedact, LayerBlock} {
		var l SecurityLayers
		l.DLP.Mode = mode
		l.DLP.Custom = want
		if _, err := c.Settings.SetSecurityLayers(ctx, l); err != nil {
			t.Fatal(err)
		}
		got, err := c.Settings.GetSecurityLayers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if g := got.Layers.DLP.Custom; len(g) != 2 || g[0] != want[0] || g[1] != want[1] {
			t.Errorf("%s: stored patterns came back as %+v, want %+v", mode, g, want)
		}
	}

	active, err := c.Policies.Active(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range active.Security.DLPBlock.Custom {
		var got shared.DLPCustom
		if err := json.Unmarshal(raw, &got); err != nil || got != want[i] {
			t.Errorf("Active pattern %d = %s (%v), want %+v", i, raw, err, want[i])
		}
	}
}
