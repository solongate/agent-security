// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package sandbox

type BoxPlan struct {
	Workspace string

	Runtime []string

	AgentTree string

	// Node is the host's node binary, set only when Runtime does not already hold it.
	Node string

	AgentExec []string

	Network bool
}