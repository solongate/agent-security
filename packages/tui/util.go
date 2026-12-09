// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package tui

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
)

var SpinFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func Truncate4(s string) string {
	r := []rune(s)
	if len(r) > 4 {
		return string(r[:4])
	}
	return s
}

func CollapseSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

// Inert shows every control character except newline and tab as a \u escape,
// and invalid UTF-8 as U+FFFD. Audit fields carry text the agent chose (tool
// names, arguments, deny reasons that quote them), and drawn raw an ESC or CSI
// in them would let the agent clear the screen, move the cursor or retitle
// the window of whoever is reviewing what it did.
func Inert(s string) string {
	if utf8.ValidString(s) && strings.IndexFunc(s, unsafeControl) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unsafeControl(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func unsafeControl(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }

func JoinColumns(cols [][]string, widths []int, height int) []string {
	out := make([]string, 0, height)
	for r := 0; r < height; r++ {
		parts := make([]string, 0, len(cols))
		for c, block := range cols {
			line := ""
			if r < len(block) {
				line = block[r]
			}
			w := lipgloss.Width(line)
			if w < widths[c] {
				line += strings.Repeat(" ", widths[c]-w)
			}
			parts = append(parts, line)
		}
		out = append(out, strings.Join(parts, "  "))
	}
	return out
}
