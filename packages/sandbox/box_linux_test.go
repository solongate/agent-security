// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

//go:build linux

package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDefaultBoxRuntimeIsNonEmpty(t *testing.T) {
	if len(DefaultBoxRuntime()) == 0 {
		t.Error("DefaultBoxRuntime() should list at least the base system paths")
	}
}

func TestBoxAvailableMatchesBwrapPresence(t *testing.T) {
	_, lookErr := exec.LookPath("bwrap")
	err := BoxAvailable()
	if lookErr != nil {
		if err == nil || !strings.Contains(err.Error(), "bwrap") {
			t.Errorf("bwrap is missing, expected BoxAvailable to say so, got %v", err)
		}
	}
}

func TestBoxLaunchRequiresAgentExec(t *testing.T) {
	if err := BoxAvailable(); err != nil {
		t.Skip("bwrap is not usable on this machine: " + err.Error())
	}
	_, err := BoxLaunch(BoxPlan{Workspace: t.TempDir()}, nil)
	if err == nil {
		t.Fatal("expected an error when AgentExec is empty")
	}
}

func TestBoxLaunchRequiresAbsoluteWorkspace(t *testing.T) {
	if err := BoxAvailable(); err != nil {
		t.Skip("bwrap is not usable on this machine: " + err.Error())
	}
	_, err := BoxLaunch(BoxPlan{Workspace: "relative/path", AgentExec: []string{"true"}}, nil)
	if err == nil {
		t.Fatal("expected an error for a relative workspace")
	}
}

func TestBoxLaunchRequiresReadableWorkspace(t *testing.T) {
	if err := BoxAvailable(); err != nil {
		t.Skip("bwrap is not usable on this machine: " + err.Error())
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	_, err := BoxLaunch(BoxPlan{Workspace: missing, AgentExec: []string{"true"}}, nil)
	if err == nil {
		t.Fatal("expected an error for a workspace that does not exist")
	}
}

func TestBoxAgentUnknownBinary(t *testing.T) {
	_, _, _, err := BoxAgent(t.TempDir(), "sg-definitely-not-a-real-binary", nil)
	if err == nil {
		t.Fatal("expected an error for a binary that is not on PATH")
	}
}

func TestBoxAgentResolvesKnownBinary(t *testing.T) {
	tree, _, exec_, err := BoxAgent(t.TempDir(), "ls", []string{"-la"})
	if err != nil {
		t.Fatal(err)
	}
	if tree == "" {
		t.Error("expected a non-empty package root")
	}
	if len(exec_) < 2 || exec_[len(exec_)-1] != "-la" {
		t.Errorf("expected the original args to be preserved, got %v", exec_)
	}
}

// nodeAgent puts a Node agent on PATH, with node replaced by the given script.
func nodeAgent(t *testing.T, node string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"agent.js": "", "node": "#!/bin/sh\n" + node + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return dir
}

func TestBoxAgentNode(t *testing.T) {
	inRuntime := "/usr/bin/node"
	inHome := "/home/dev/.volta/tools/image/node/22.11.0/bin/node"
	cases := []struct {
		name     string
		script   string
		wantNode string
		wantExec string
	}{
		{"in a runtime path", "echo " + inRuntime, "", inRuntime},
		{"behind a shim in the home directory", "echo " + inHome, inHome, boxNode},
		{"asked from outside the workspace", `[ "$(pwd)" = / ] && echo ` + inHome, inHome, boxNode},
		{"asked without NODE_OPTIONS", `[ -z "$NODE_OPTIONS" ] && echo ` + inHome, inHome, boxNode},
	}
	t.Setenv("NODE_OPTIONS", "--require ./setup.js")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodeAgent(t, tc.script)
			_, node, exec_, err := BoxAgent(t.TempDir(), "agent.js", []string{"--resume"})
			if err != nil {
				t.Fatal(err)
			}
			if node != tc.wantNode {
				t.Errorf("node = %q, want %q", node, tc.wantNode)
			}
			if want := []string{tc.wantExec, "/opt/agent/agent.js", "--resume"}; !slices.Equal(exec_, want) {
				t.Errorf("exec = %q, want %q", exec_, want)
			}
		})
	}
}

func TestBoxAgentNodeShimWithoutAnInstall(t *testing.T) {
	for name, script := range map[string]string{"fails": "exit 1", "prints no path": "echo none"} {
		t.Run(name, func(t *testing.T) {
			nodeAgent(t, script)
			if _, _, _, err := BoxAgent(t.TempDir(), "agent.js", nil); err == nil {
				t.Fatal("expected an error when no node binary can be found")
			}
		})
	}
}

func TestBoxAgentDoesNotRunNodeFromTheWorkspace(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	ws := nodeAgent(t, ": > "+ran+"; echo /usr/bin/node")
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(ws, alias); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(ws, "node"), filepath.Join(linked, "node")); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"on PATH": ws, "through an alias": alias, "linked from outside": linked + ":" + ws} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PATH", path)
			if _, _, _, err := BoxAgent(ws, "agent.js", nil); err == nil {
				t.Error("expected BoxAgent to refuse a node the agent can write to")
			}
			if _, err := os.Stat(ran); err == nil {
				t.Error("node from the workspace was run outside the box")
			}
		})
	}
}
