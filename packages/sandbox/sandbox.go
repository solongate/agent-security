// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package sandbox

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
)

// Plan describes the confinement `solongate run` asks the operating system to
// apply to one agent process. It is the weaker of the two confinement paths:
// the kernel is told which paths the agent may not touch, but the agent's own
// directories and everything it can already read stay reachable.
//
// The two shapes are told apart by Workspace. Set, the plan is an allowlist
// and only Workspace and the Runtime lists exist to the agent. Unset, it is a
// denylist and only Deny and Immutable are enforced, on top of whatever the
// agent could already reach. A backend implementing Launch has to honor that
// difference, because an allowlist that silently behaved like a denylist
// would leave $HOME readable.
type Plan struct {
	// Deny lists paths the agent may not open at all. Only read in the
	// denylist shape.
	Deny []string

	// Workspace is the one directory the agent may write to. Setting it
	// switches the whole plan to the allowlist shape, so it is not just
	// another writable path.
	Workspace string

	// RuntimeRead lists paths that stay readable but never writable, such
	// as the system libraries the agent's own interpreter needs. Without
	// them an allowlist plan cannot start the agent at all.
	RuntimeRead []string

	// RuntimeWrite lists paths outside Workspace the agent may also write
	// to, for the few programs that need a scratch directory to run.
	RuntimeWrite []string

	// Immutable lists paths the agent may read but not change, so a file
	// the policy depends on cannot be rewritten by the process it governs.
	Immutable []string
}

// Confined reports whether the plan asks for any confinement at all. A plan
// with neither a Workspace nor a Deny list would launch the agent loose, so
// callers refuse to start it rather than run it unprotected.
func (p Plan) Confined() bool { return p.Workspace != "" || len(p.Deny) > 0 }

// Allowlist reports whether the plan confines by allowing only Workspace and
// the Runtime lists, rather than by denying named paths. Every Launch
// implementation branches on this, because the two shapes build different
// kernel rules.
func (p Plan) Allowlist() bool { return p.Workspace != "" }

// Report is what a Launch implementation returns alongside its error: what
// the operating system actually applied, so the caller can tell the user which
// mechanism is in force and what it does not cover. A Report is still returned
// when the error is non-nil, carrying whatever was learned before the failure.
type Report struct {
	// Mechanism names the OS facility that was used, such as "Landlock" or
	// "Seatbelt". It is empty when none could be applied, which is how a
	// caller tells "this platform has no confinement" from "confinement was
	// applied and failed".
	Mechanism string

	// Enforced is true only once the kernel has accepted the rules. It is
	// not set merely because a mechanism was found.
	Enforced bool

	// Notes are lines to show the user about what this confinement does and
	// does not cover, including kernel limitations that weaken it.
	Notes []string

	// ABI is the version of the confinement interface the kernel reported,
	// where one applies. Older versions accept fewer restrictions, so the
	// backend uses it to warn about what it could not enforce.
	ABI int

	// Err is the failure, kept on the Report so a caller that only inspects
	// the Report still sees why nothing was enforced.
	Err error
}

var ErrUnsupported = errors.New("no OS-level confinement is implemented for this platform")

func DefaultRuntimeRead() []string {
	return []string{

		"/usr", "/bin", "/lib", "/lib64", "/sbin", "/opt",

		"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf",
		"/etc/localtime", "/etc/ssl", "/etc/pki", "/etc/ca-certificates",
		"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",

		"/proc/self", "/sys/devices/system/cpu",
	}
}

func DefaultRuntimeWrite() []string { return nil }

func DefaultRuntimeDevices() []string {
	return []string{
		"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom",
		"/dev/tty", "/dev/pts", "/dev/ptmx",
	}
}

func LaunchTargetPaths(name string) []string {
	if name == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || p == "/" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	resolved, err := exec.LookPath(name)
	if err != nil {

		return nil
	}
	add(filepath.Dir(resolved))

	real, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		return out
	}
	add(packageRoot(filepath.Dir(real)))
	return out
}

func packageRoot(dir string) string {
	for i := 0; i < 4; i++ {
		base := filepath.Base(dir)
		parent := filepath.Dir(dir)
		if base == "bin" || base == "lib" || base == "dist" || base == "build" {
			dir = parent
			continue
		}

		if filepath.Base(parent) == "node_modules" || strings.HasPrefix(filepath.Base(parent), "@") {
			return dir
		}
		return dir
	}
	return dir
}