// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package sandbox

// BoxPlan describes the confinement `solongate sandbox` asks for: a closed box
// in which the agent sees only the paths named here and nothing else on the
// machine. It is the stronger of the two confinement paths, and unlike Plan it
// is always an allowlist, so it has no Deny list and no Workspace switch.
//
// The agent's own program is not reachable inside a fresh mount namespace, so
// AgentTree and AgentExec say where to bind it in and what to run once it is
// there. Both come from BoxAgent, which resolves the program on the host and
// rewrites the path it will have inside the box.
type BoxPlan struct {
	// Workspace is the one directory the agent may read and write, and the
	// only path from the host that is bound in writable.
	Workspace string

	// Runtime lists the system paths bound in read-only, enough to start an
	// interpreter and resolve names, and nothing more.
	Runtime []string

	// AgentTree is the host directory holding the agent's program, bound
	// read-only at /opt/agent inside the box. It is empty when the agent
	// needs no separate tree, in which case nothing is bound there.
	AgentTree string

	// AgentExec is the command to run inside the box, already rewritten to
	// the path it has under /opt/agent rather than the host path. An empty
	// slice is refused rather than run as an empty command.
	AgentExec []string

	// Network leaves the box's network namespace unshared when false, so
	// the agent cannot reach anything off the machine. Setting it true is
	// the only way the agent gets network at all.
	Network bool
}