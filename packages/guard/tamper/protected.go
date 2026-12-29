// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package tamper

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/solongate/agent-security/packages/policy"
	"github.com/solongate/agent-security/packages/shared"
)

// UserProtectedCheck refuses a tool call that names a path the user protected
// with `solongate policy protect`. Those are stored absolute, while agents
// mostly name files relative to the project they run in, so a relative path
// is also checked resolved against cwd.
func UserProtectedCheck(toolName string, args map[string]interface{}, sec *shared.Security, cwd string) string {
	if sec == nil || len(sec.ProtectedPaths) == 0 {
		return ""
	}
	norm := make([]string, 0, len(sec.ProtectedPaths))
	for _, p := range sec.ProtectedPaths {
		if p = strings.TrimSpace(p); p != "" {
			norm = append(norm, NormPath(resolveLinks(filepath.Clean(p))))
		}
	}
	if len(norm) == 0 {
		return ""
	}

	for _, raw := range ExtractTargetPaths(args) {
		if hit := underProtectedFrom(raw, cwd, norm); hit != "" {
			return protectedReason(raw, hit)
		}
	}

	isExec := policy.IsExecTool(toolName) || GuardToolsExec[strings.ToLower(toolName)]
	for _, raw := range policy.ExtractPaths(args, isExec) {
		if hit := underProtectedFrom(raw, cwd, norm); hit != "" {
			return protectedReason(raw, hit)
		}
	}

	if isExec {
		for _, cmd := range policy.ExtractCommands(args) {
			c := NormPath(cmd)
			for _, p := range norm {
				if strings.Contains(c, p) {
					return protectedReason(p, p)
				}
			}
		}
	}
	return ""
}

// underProtectedFrom checks raw as written and, when it is relative and cwd
// is known, as resolved against cwd. The unresolved check stays because a
// protected path may itself have been written relative.
func underProtectedFrom(raw, cwd string, norm []string) string {
	if hit := underProtected(raw, norm); hit != "" {
		return hit
	}
	raw = strings.TrimSpace(raw)
	// The shell expands "~/.ssh/id_rsa" or "$HOME/.ssh/id_rsa" to a protected
	// absolute path that never appears in the command text, so without this
	// a home-relative spelling walks straight past protect.
	if home := expandHome(raw); home != "" {
		return underProtected(home, norm)
	}
	if cwd == "" || raw == "" || filepath.IsAbs(raw) {
		return ""
	}
	return underProtected(filepath.Join(cwd, raw), norm)
}

// expandHome returns raw with a leading ~, $HOME or ${HOME} replaced by the
// home directory, or "" when raw does not start with one.
func expandHome(raw string) string {
	for _, prefix := range []string{"~", "${HOME}", "$HOME"} {
		rest, ok := strings.CutPrefix(raw, prefix)
		if !ok || (rest != "" && rest[0] != '/' && rest[0] != '\\') {
			continue
		}
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		return home + rest
	}
	return ""
}

func underProtected(raw string, norm []string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// The literal path is checked first, then the path the kernel would open.
	// Without the second check a symlink elsewhere that points into a protected
	// directory reads as an unprotected path (issue #247).
	clean := filepath.Clean(raw)
	if hit := matchUnder(NormPath(clean), norm); hit != "" {
		return hit
	}
	if filepath.IsAbs(clean) {
		if real := resolveLinks(clean); real != clean {
			return matchUnder(NormPath(real), norm)
		}
	}
	return ""
}

func matchUnder(np string, norm []string) string {
	for _, p := range norm {
		if np == p || strings.HasPrefix(np, p+"/") {
			return p
		}
	}
	return ""
}

// resolveLinks returns p with every symlink in it followed, as the kernel
// would when opening it. A final component that does not exist yet (a file
// about to be written) is kept, but its parents are still resolved, so
// writing through a link to a missing file is caught too. A dangling link is
// followed to its target, which EvalSymlinks cannot do on its own. Falls back
// to the cleaned path when nothing can be resolved.
func resolveLinks(p string) string {
	const maxHops = 255
	p = filepath.Clean(p)
	rest := ""
	cur := p
	for hops := 0; hops < maxHops; hops++ {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return real
			}
			return filepath.Join(real, rest)
		}
		if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(cur); err == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(cur), target)
				}
				cur = filepath.Clean(target)
				continue
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
	return p
}

func protectedReason(named, hit string) string {
	if named == hit {
		return `Protected path: "` + hit + `" cannot be read, written or deleted by an agent`
	}
	return `Protected path: "` + named + `" is inside "` + hit + `", which cannot be read, written or deleted by an agent`
}

// SandboxRequired refuses a tool call when the machine is configured to
// require sandbox confinement and this process cannot be shown to have it.
// It returns "" when the call is allowed, and a message explaining what to
// change when it is refused.
//
// The two flags from shared.VerifiedInSandbox are read differently on
// purpose. Not confined and conclusively so means the kernel proved the
// process is not confined, and the refusal says how to start the agent
// properly. Inconclusive means the check could not tell, and the refusal
// says so rather than claiming the agent was not sandboxed, because a
// machine that cannot be verified is not the same as one that failed.
func SandboxRequired(sec *shared.Security) string {
	if sec == nil || !sec.RequireSandbox {
		return ""
	}
	confined, conclusive := shared.VerifiedInSandbox(sec.ProtectedPaths)
	if confined && conclusive {
		return ""
	}
	if !conclusive {
		return "Refused: this machine requires agents to be started with `solongate run` or " +
			"`solongate sandbox`, and there is no way to confirm that this one was. " +
			"Add a protected path, or use `solongate sandbox`, which can be verified."
	}
	if shared.InSandbox() {

		return "Refused: this process carries a sandbox marker but is not confined, " +
			"the kernel says otherwise. Start the agent with `solongate run` or " +
			"`solongate sandbox`, and remove SOLONGATE_SANDBOX from your shell profile."
	}
	return "Refused: this machine requires agents to be started with `solongate run` or " +
		"`solongate sandbox`. Protected paths are enforced by the operating system there, " +
		"and by string matching anywhere else."
}
