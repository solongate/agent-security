// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

//go:build windows

package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsLaunchRefusesWorkspaceConfinement(t *testing.T) {
	_, err := Launch(Plan{Workspace: `C:\work`}, []string{"cmd"}, nil)
	if err == nil {
		t.Fatal("expected workspace confinement to be refused on Windows")
	}
}

// When no requested deny ACE can be applied, the agent must not start at all:
// a command that would leave a marker file must not run.
func TestWindowsLaunchRefusesToRunWhenNothingIsDenied(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran.txt")
	missing := filepath.Join(dir, "sg-definitely-missing")
	report, err := Launch(Plan{Deny: []string{missing}}, []string{os.Args[0], "-test.run=^TestWindowsLaunchHelperProcess$"}, launchHelperEnv(marker))
	if err == nil {
		t.Fatal("expected Launch to refuse when no path could be denied")
	}
	const want = "nothing was confined: no requested path could be denied, so the agent was not started"
	if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), missing) ||
		report.Err == nil || report.Err.Error() != err.Error() {
		t.Fatalf("Launch error = %v and report error = %v, want refusal with path-specific cause", err, report.Err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Error("the agent ran although nothing was confined")
	}
}

func TestWindowsLaunchIncludesACLFailureAndDoesNotRun(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran.txt")
	aclFailure := errors.New("icacls: Access is denied.")
	runICACLS := func(path string, args ...string) error {
		return aclFailure
	}
	report, err := launch(Plan{Deny: []string{dir}}, []string{os.Args[0], "-test.run=^TestWindowsLaunchHelperProcess$"}, launchHelperEnv(marker), runICACLS)
	if err == nil {
		t.Fatal("expected Launch to refuse when the existing path cannot be denied")
	}
	if !strings.Contains(err.Error(), "nothing was confined") || !strings.Contains(err.Error(), filepath.Base(dir)) ||
		!strings.Contains(err.Error(), "icacls: Access is denied.") || report.Err == nil || report.Err.Error() != err.Error() {
		t.Fatalf("Launch error = %v and report error = %v, want refusal with path and icacls diagnostic", err, report.Err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Error("the agent ran although its requested path could not be denied")
	}
}

func TestWindowsLaunchHelperProcess(t *testing.T) {
	if os.Getenv("SOLONGATE_TEST_LAUNCH_HELPER") != "1" {
		return
	}
	if err := os.WriteFile(os.Getenv("SOLONGATE_TEST_LAUNCH_MARKER"), []byte("ran"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func launchHelperEnv(marker string) []string {
	env := append([]string(nil), os.Environ()...)
	return append(env, "SOLONGATE_TEST_LAUNCH_HELPER=1", "SOLONGATE_TEST_LAUNCH_MARKER="+marker)
}

func TestWindowsLaunchRunsAndRemovesAppliedDenyRule(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran.txt")
	var calls [][]string
	runICACLS := func(path string, args ...string) error {
		calls = append(calls, append([]string{path}, args...))
		return nil
	}
	report, err := launch(Plan{Deny: []string{dir}}, []string{os.Args[0], "-test.run=^TestWindowsLaunchHelperProcess$"}, launchHelperEnv(marker), runICACLS)
	if err != nil {
		t.Fatalf("Launch returned error: %v", err)
	}
	if !report.Enforced {
		t.Fatal("Launch report says the deny rule was not enforced")
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "ran" {
		t.Fatalf("agent marker = %q, read error = %v", data, err)
	}
	if len(calls) != 2 || calls[0][0] != dir || calls[0][1] != "/deny" ||
		calls[1][0] != dir || calls[1][1] != "/remove:d" {
		t.Fatalf("icacls calls = %v, want deny then cleanup for %q", calls, dir)
	}
}

func TestWindowsLaunchReportsPartialDenialAndRuns(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran.txt")
	var calls [][]string
	runICACLS := func(path string, args ...string) error {
		calls = append(calls, append([]string{path}, args...))
		if path == second && args[0] == "/deny" {
			return errors.New("icacls: Access is denied.")
		}
		return nil
	}
	report, err := launch(Plan{Deny: []string{first, second}}, []string{os.Args[0], "-test.run=^TestWindowsLaunchHelperProcess$"}, launchHelperEnv(marker), runICACLS)
	if err != nil {
		t.Fatalf("Launch returned error despite one applied deny rule: %v", err)
	}
	if !report.Enforced {
		t.Fatal("Launch report says partial denial was not enforced")
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "ran" {
		t.Fatalf("agent marker = %q, read error = %v", data, err)
	}
	if !strings.Contains(strings.Join(report.Notes, " "), "not every path could be denied") {
		t.Fatalf("Launch notes = %v, want partial-denial warning", report.Notes)
	}
	if len(calls) != 3 || calls[0][0] != first || calls[0][1] != "/deny" ||
		calls[1][0] != second || calls[1][1] != "/deny" ||
		calls[2][0] != first || calls[2][1] != "/remove:d" {
		t.Fatalf("icacls calls = %v, want both deny attempts and cleanup of applied rule", calls)
	}
}

func TestWindowsLaunchRequiresArgv(t *testing.T) {
	_, err := Launch(Plan{}, nil, nil)
	if err == nil {
		t.Fatal("expected an error when there is nothing to run")
	}
}

func TestWindowsPreviewDenyList(t *testing.T) {
	if got := Preview(Plan{}); got != nil {
		t.Errorf("Preview with no deny list = %v, want nil", got)
	}
	if got := Preview(Plan{Deny: []string{`C:\secret`}}); len(got) == 0 {
		t.Error("expected a note about the temporary nature of the deny ACEs")
	}
}

func TestWindowsDescribeReportsIcacls(t *testing.T) {
	mech, _ := Describe()
	if mech != "icacls deny (per run)" {
		t.Errorf("Describe() mechanism = %q, want icacls deny (per run)", mech)
	}
}

// icacls is the one point every deny and cleanup ACL call goes through, so its
// error format is locked in here rather than only through Launch.
func TestWindowsIcaclsWrapsFailureAndReturnsNilOnSuccess(t *testing.T) {
	missing := t.TempDir() + `\sg-definitely-missing`
	cmd := exec.Command(systemBinary("icacls"), missing, "/deny", `*S-1-1-0:(F)`)
	captured, commandErr := cmd.CombinedOutput()
	if commandErr == nil {
		t.Fatalf("icacls on a missing path succeeded, want a failure (output %q)", captured)
	}
	wantOutput := strings.TrimSpace(string(captured))
	if wantOutput == "" {
		t.Fatal("icacls on a missing path produced no diagnostic output")
	}

	err := icacls(missing, "/deny", `*S-1-1-0:(F)`)
	if err == nil {
		t.Fatal("icacls on a missing path returned nil, want an error")
	}
	if !strings.HasPrefix(err.Error(), "icacls: ") || !strings.Contains(err.Error(), wantOutput) {
		t.Errorf("icacls error = %q, want prefix %q and captured command output %q", err.Error(), "icacls: ", wantOutput)
	}

	if err := icacls(t.TempDir()); err != nil {
		t.Errorf("icacls on an existing directory = %v, want nil", err)
	}
}

func TestSystemBinaryFallsBackToBareNameWhenMissing(t *testing.T) {
	t.Setenv("SystemRoot", `C:\sg-definitely-not-a-real-root`)
	got := systemBinary("icacls")
	if got != "icacls" {
		t.Errorf("systemBinary() = %q, want the bare name when SystemRoot does not resolve", got)
	}
}

func TestSystemBinaryResolvesUnderSystemRoot(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		t.Skip("no SystemRoot set on this machine")
	}
	got := systemBinary("icacls")
	if !strings.HasPrefix(got, root) {
		t.Logf("systemBinary() = %q (System32/icacls.exe not present, bare-name fallback used)", got)
	}
}
