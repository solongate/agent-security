// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package sandbox

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
)

type Plan struct {
	Deny []string

	Workspace string

	RuntimeRead []string

	RuntimeWrite []string

	Immutable []string
}

func (p Plan) Confined() bool { return p.Workspace != "" || len(p.Deny) > 0 }

func (p Plan) Allowlist() bool { return p.Workspace != "" }

type Report struct {
	Mechanism string

	Enforced bool

	Notes []string

	ABI int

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

// packageRoot is the directory holding the launcher's own package files, the
// tree the sandbox grants read access to (and the box mounts at /opt/agent).
// Inside node_modules that is the package directory itself, however deep the
// entry point sits (dist/cli, lib/esm, ...); a leaf directory would leave the
// agent unable to reach the rest of its own package.
func packageRoot(dir string) string {
	if root, ok := nodeModulesPackage(dir); ok {
		return root
	}
	for i := 0; i < 4; i++ {
		base := filepath.Base(dir)
		if base == "bin" || base == "lib" || base == "dist" || base == "build" {
			dir = filepath.Dir(dir)
			continue
		}
		return dir
	}
	return dir
}

// nodeModulesPackage returns the package directory (node_modules/<name> or
// node_modules/@scope/<name>) under the innermost node_modules in dir, if any.
func nodeModulesPackage(dir string) (string, bool) {
	sep := string(filepath.Separator)
	parts := strings.Split(filepath.Clean(dir), sep)
	for i := len(parts) - 2; i >= 0; i-- {
		if parts[i] != "node_modules" {
			continue
		}
		end := i + 2
		if strings.HasPrefix(parts[i+1], "@") {
			end = i + 3
		}
		if end > len(parts) {
			return "", false
		}
		return strings.Join(parts[:end], sep), true
	}
	return "", false
}