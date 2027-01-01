// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package panels

import (
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/solongate/agent-security/packages/core/client"
	"github.com/solongate/agent-security/packages/core/config"
	"github.com/solongate/agent-security/packages/core/health"
	"github.com/solongate/agent-security/packages/core/install"
)

func (p *Settings) key(k tea.KeyMsg) tea.Cmd {
	s := k.String()

	if p.editing != "" {

		if s == "esc" {
			p.editing = ""
			p.input.Blur()
			return nil
		}
		if s != "enter" {
			var cmd tea.Cmd
			p.input, cmd = p.input.Update(k)
			return cmd
		}
		return p.submitInput()
	}

	rows := p.allRows()
	cur := p.current()
	p.msg = nil

	switch {
	case s == "up":
		p.sel = max(0, p.sel-1)
		p.confirmDel = ""
	case s == "down":
		p.sel = min(len(rows)-1, p.sel+1)
		p.confirmDel = ""
	case s == "enter" || s == " ":
		return p.activate(cur)
	case s == "m" && (cur.kind == "self" || cur.kind == "ll-enabled"):
		return p.activate(cur)
	case s == "e" && cur.kind == "ll-path":
		return p.activate(cur)
	case s == "d" && cur.kind == "guard":
		if p.installBusy {
			return nil
		}
		p.installBusy = true
		p.msg = &setMessage{text: "removing the guard from this device…"}
		t := p.tag()
		return tea.Batch(
			tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return setSpinMsg{t} }),
			func() tea.Msg {
				r := install.Uninstall()
				return setInstallMsg{genTag: t, verb: "remove", ok: r.OK, message: r.Message, notes: r.Notes}
			},
		)
	case s == "r":
		p.readDisk()
		return p.reloadAll()
	}
	return nil
}

func (p *Settings) beginInput(value string) {
	p.input.SetValue(value)
	p.input.CursorEnd()
	p.input.Focus()
}

func (p *Settings) activate(r setRow) tea.Cmd {
	switch r.kind {
	case "range":

		next := config.UpdateRangeLong
		if config.UpdateRangeOf(p.deps.Cfg) == config.UpdateRangeLong {
			next = config.UpdateRangeShort
		}
		if err := config.SetUpdateRange(next); err != nil {
			p.msg = &setMessage{text: "✗ " + errText(err), bad: true}
			return nil
		}
		p.deps.Cfg = config.LoadTUIConfig()
		if next == config.UpdateRangeShort {
			p.msg = &setMessage{text: "✓ short · updates take every commit on the branch"}
		} else {
			p.msg = &setMessage{text: "✓ long · updates take tagged releases only"}
		}
		return nil

	case "guard":
		if p.installBusy {
			return nil
		}
		p.installBusy = true
		p.msg = &setMessage{text: "installing the guard…"}
		t := p.tag()
		return tea.Batch(
			tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return setSpinMsg{t} }),
			func() tea.Msg {
				r := install.Install()
				return setInstallMsg{genTag: t, verb: "install", ok: r.OK, message: r.Message, notes: r.Notes}
			},
		)

	case "doctor":
		if p.diagBusy {
			return nil
		}
		p.diagBusy = true
		p.diagStep = 0
		p.diag = nil
		p.msg = nil
		client := p.deps.Client
		t := p.tag()
		return tea.Batch(
			tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return setSpinMsg{t} }),
			func() tea.Msg { return setDoctorMsg{genTag: t, checks: health.CollectChecks(bg(), client)} },
		)

	case "repair":
		if p.installBusy {
			return nil
		}
		p.installBusy = true
		p.repairReport = nil
		p.msg = &setMessage{text: "restoring the protection files…"}
		t := p.tag()
		return tea.Batch(
			tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return setSpinMsg{t} }),
			func() tea.Msg {
				r := install.Repair()
				return setInstallMsg{genTag: t, verb: "repair", ok: r.OK, message: r.Message, notes: r.Notes, repair: &r}
			},
		)

	case "self":
		if !p.haveSelf || p.selfErr != nil {
			return nil
		}
		want := !p.selfProt
		label := "self-protection enabled"
		if !want {
			label = "self-protection disabled"
		}
		return p.run(label, func() error {
			_, err := p.deps.Client.Settings.SetSelfProtection(bg(), want)
			return err
		}, "self")

	case "ll-enabled":
		if !p.haveLocal || p.localErr != nil {
			return nil
		}
		if !p.local.Enabled && strings.TrimSpace(p.local.Path) == "" {
			p.msg = &setMessage{text: "set a path first (↓ then enter)", bad: true}
			return nil
		}
		want := !p.local.Enabled
		label := "local logs enabled"
		if !want {
			label = "local logs disabled"
		}
		path := p.local.Path
		return p.run(label, func() error {
			_, err := p.deps.Client.Settings.SetLocalLogs(bg(), client.LocalLogsConfig{Enabled: want, Path: path})
			return err
		}, "local")

	case "ll-path":
		// Saving a path writes the enabled switch with it, and without a loaded
		// value that would turn local logs off.
		if !p.haveLocal || p.localErr != nil {
			return nil
		}
		p.editing = "path"
		p.beginInput(p.local.Path)

	}
	return nil
}

func (p *Settings) submitInput() tea.Cmd {
	v := strings.TrimSpace(p.input.Value())
	which := p.editing
	p.editing = ""
	p.input.Blur()

	switch which {
	case "path":
		enabled := p.haveLocal && p.local.Enabled && v != ""
		label := "path cleared (logging to the default folder)"
		if v != "" {
			label = "path saved"
			if !enabled {
				label += " (press enter on enabled to turn on)"
			}
		}
		return p.run(label, func() error {
			_, err := p.deps.Client.Settings.SetLocalLogs(bg(), client.LocalLogsConfig{Enabled: enabled, Path: v})
			return err
		}, "local")

	}
	return nil
}