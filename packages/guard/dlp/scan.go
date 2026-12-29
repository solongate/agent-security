// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package dlp

import (
	"github.com/solongate/agent-security/packages/shared"
)

// maxDLPHits caps how many pattern names ScanText reports for one text. The
// caller only needs enough names to name what leaked and to pick a denial
// reason; scanning the rest of the pattern list cannot change the decision, so
// the cap keeps a text that trips many patterns from costing a full sweep.
const maxDLPHits = 5

func ScanText(text string, cfg *shared.DLPConfig) []string {
	if cfg == nil || text == "" || (len(cfg.Patterns) == 0 && len(cfg.Custom) == 0) {
		return nil
	}
	enabled := make(map[string]bool, len(cfg.Patterns))
	for _, n := range cfg.Patterns {
		enabled[n] = true
	}
	var hits []string
	for i := 0; i < shared.DLPPatternCount(); i++ {
		name, re := shared.DLPPatternAt(i)
		if !enabled[name] {
			continue
		}
		if re.MatchString(text) {
			hits = append(hits, name)
			if len(hits) >= maxDLPHits {
				return hits
			}
		}
	}
	for _, c := range cfg.Custom {
		re, err := shared.GlobToRegexp(c.Re)
		if err != nil {
			continue
		}
		name := c.Name
		if name == "" {
			name = "custom"
		}
		if re.MatchString(text) {
			hits = append(hits, name)
			if len(hits) >= maxDLPHits {
				return hits
			}
		}
	}
	return hits
}

func LoadRedactCfg(sec *shared.Security) *shared.DLPConfig {
	if sec == nil {
		return nil
	}
	if sec.DLPRedact != nil {
		return sec.DLPRedact
	}
	return sec.DLPBlock
}

func LoadScanCfg(sec *shared.Security) *shared.DLPConfig {
	if sec == nil {
		return nil
	}
	if sec.DLPRedact != nil {
		return sec.DLPRedact
	}
	if sec.DLPBlock != nil {
		return sec.DLPBlock
	}
	return sec.DLPObserve
}