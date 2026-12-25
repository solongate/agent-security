// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

//go:build linux

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// boxNode is where a node binary from outside the runtime paths is mounted. Its
// own path is usually under $HOME, which must not exist inside the box.
const boxNode = "/opt/node/bin/node"

func DefaultBoxRuntime() []string {
	return []string{

		"/usr", "/bin", "/lib", "/lib64", "/sbin",

		"/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/localtime",
		"/etc/ssl", "/etc/ca-certificates",
	}
}

func BoxAvailable() error {
	if _, err := exec.LookPath("bwrap"); err != nil {
		return errors.New("bwrap is not installed, and the closed box is built with it. " +
			"Install bubblewrap (Debian/Ubuntu: apt install bubblewrap, Fedora: dnf install bubblewrap, " +
			"Arch: pacman -S bubblewrap). There is no weaker fallback on purpose: a box that " +
			"quietly became a permission layer would claim more than it does")
	}

	if b, err := os.ReadFile("/proc/sys/kernel/unprivileged_userns_clone"); err == nil {
		if strings.TrimSpace(string(b)) == "0" {
			return errors.New("unprivileged user namespaces are disabled on this kernel " +
				"(/proc/sys/kernel/unprivileged_userns_clone is 0), so no box can be built. " +
				"Enable them, or use `solongate run` for the weaker path-permission confinement")
		}
	}
	if b, err := os.ReadFile("/proc/sys/user/max_user_namespaces"); err == nil {
		if strings.TrimSpace(string(b)) == "0" {
			return errors.New("this kernel allows no user namespaces " +
				"(/proc/sys/user/max_user_namespaces is 0), so no box can be built")
		}
	}
	return nil
}

func BoxLaunch(p BoxPlan, env []string) (Report, error) {
	rep := Report{Mechanism: "mount namespace (bubblewrap)"}

	if err := BoxAvailable(); err != nil {
		rep.Mechanism = ""
		rep.Err = err
		return rep, err
	}
	if len(p.AgentExec) == 0 {
		rep.Err = errors.New("nothing to run")
		return rep, rep.Err
	}
	ws := filepath.Clean(p.Workspace)
	if !filepath.IsAbs(ws) {
		rep.Err = errors.New("workspace must be an absolute path, got " + p.Workspace)
		return rep, rep.Err
	}
	if err := checkWorkspaceRoot(ws); err != nil {
		rep.Err = err
		return rep, rep.Err
	}
	if st, err := os.Stat(ws); err != nil || !st.IsDir() {
		rep.Err = errors.New("workspace " + ws + " is not a readable directory")
		return rep, rep.Err
	}

	bw, err := exec.LookPath("bwrap")
	if err != nil {
		rep.Mechanism = ""
		rep.Err = err
		return rep, err
	}

	args := []string{
		"bwrap",

		"--unshare-all",

		"--die-with-parent",

		"--new-session",

		"--cap-drop", "ALL",

		"--tmpfs", "/",
	}

	if p.Network {
		args = append(args, "--share-net")
	}

	var bound []string
	for _, d := range p.Runtime {
		if d == "" {
			continue
		}
		if _, err := os.Stat(d); err != nil {
			continue
		}
		args = append(args, "--ro-bind", d, d)
		bound = append(bound, d)
	}

	args = append(args, "--bind", ws, "/workspace")

	if p.AgentTree != "" {
		args = append(args, "--ro-bind", p.AgentTree, "/opt/agent")
	}

	if p.Node != "" {
		args = append(args, "--ro-bind", p.Node, boxNode,
			"--setenv", "PATH", filepath.Dir(boxNode)+":"+os.Getenv("PATH"))
		bound = append(bound, boxNode)
	}

	args = append(args,

		"--proc", "/proc",

		"--dev", "/dev",

		"--tmpfs", "/tmp",
		"--chdir", "/workspace",
	)
	args = append(args, "--", p.AgentExec[0])
	args = append(args, p.AgentExec[1:]...)

	rep.Enforced = true
	rep.Notes = append(rep.Notes,
		"the agent's root is a tmpfs; these are the only things in it:",
		"  /workspace   "+ws+"   read-write",
		"  /opt/agent   the agent's own program   read-only",
		"  "+strings.Join(bound, " ")+"   read-only",
		"  /proc        this box's processes only",
		"  /dev         null, zero, full, random, urandom, tty",
		"  /tmp         empty, and gone when the box exits",
		"$HOME, /etc/passwd and every other project are ABSENT, not forbidden:",
		"there is no path to them from inside.",
	)

	if p.Network {
		rep.Notes = append(rep.Notes,
			"the network IS reachable, so the agent can talk to its model; what",
			"leaves over it is the DLP and egress layers' job, not the box's.")
	} else {
		rep.Notes = append(rep.Notes,
			"the network is unreachable too, so nothing can leave this box at all, ",
			"and an agent that cannot reach its model can only do offline work.")
	}

	if err := syscall.Exec(bw, args, env); err != nil {
		rep.Enforced = false
		rep.Err = err
		return rep, err
	}
	return rep, nil
}

func BoxAgent(ws, name string, argv []string) (tree, node string, exec_ []string, err error) {
	resolved, err := exec.LookPath(name)
	if err != nil {
		return "", "", nil, errors.New(name + " is not on PATH")
	}
	real, err := filepath.EvalSymlinks(resolved)
	if err != nil {
		real = resolved
	}
	tree = packageRoot(filepath.Dir(real))

	rel, err := filepath.Rel(tree, real)
	if err != nil {
		return "", "", nil, err
	}
	inside := filepath.Join("/opt/agent", rel)

	switch filepath.Ext(real) {
	case ".js", ".mjs", ".cjs":
		interp, nerr := nodeBinary(ws)
		if nerr != nil {
			return "", "", nil, nerr
		}
		if !inBoxRuntime(interp) {
			node, interp = interp, boxNode
		}
		exec_ = append([]string{interp, inside}, argv...)
	default:
		exec_ = append([]string{inside}, argv...)
	}
	return tree, node, exec_, nil
}

// nodeBinary asks node for its own path instead of following symlinks: volta,
// asdf and mise put a shim on PATH, and only the shim knows the install behind it.
// This runs outside the box, so nothing the agent can write in its workspace may
// decide what runs: neither a node found there nor a version file, hence the "/".
func nodeBinary(ws string) (string, error) {
	node, err := exec.LookPath("node")
	if err != nil {
		return "", errors.New("the agent is a Node program and node is not on PATH")
	}
	root, err := filepath.EvalSymlinks(ws)
	if err != nil {
		return "", err
	}
	for _, p := range []string{filepath.Dir(node), node} {
		p, err := filepath.EvalSymlinks(p)
		if err != nil || p == root || strings.HasPrefix(p, root+"/") {
			return "", errors.New("refusing to run " + node + ": the agent can write to it from the workspace")
		}
	}

	cmd := exec.Command(node, "-p", "process.execPath")
	cmd.Dir = "/"
	cmd.Env = append(cmd.Environ(), "NODE_OPTIONS=")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", errors.New("could not find the node binary behind " + node + ": " + err.Error())
	}
	real := strings.TrimSpace(string(out))
	if !filepath.IsAbs(real) {
		return "", errors.New("could not find the node binary behind " + node)
	}
	return real, nil
}

func inBoxRuntime(path string) bool {
	for _, d := range DefaultBoxRuntime() {
		if strings.HasPrefix(path, d+"/") {
			return true
		}
	}
	return false
}