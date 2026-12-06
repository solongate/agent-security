// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package shared

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestGuessPermission(t *testing.T) {
	cases := []struct {
		tool string
		want string
	}{
		{"apply_patch", "WRITE"},
		{"ApplyPatch", "WRITE"},
		{"Bash", "EXECUTE"},
		{"ShellExec", "EXECUTE"},
		{"RunCommand", "EXECUTE"},
		{"Monitor", "EXECUTE"},
		{"EnterWorktree", "EXECUTE"},
		{"ExitWorktree", "EXECUTE"},
		{"WebFetch", "NETWORK"},
		{"curl", "NETWORK"},
		{"WebSearch", "NETWORK"},
		{"Write", "WRITE"},
		{"CreateFile", "WRITE"},
		{"DeleteFile", "WRITE"},
		{"Mkdir", "WRITE"},
		{"drop_table", "WRITE"},
		{"purge_cache", "WRITE"},
		{"destroy_instance", "WRITE"},
		{"send_email", "NETWORK"},
		{"publish_post", "NETWORK"},
		{"rm_rf", "WRITE"},
		{"unlink", "WRITE"},
		{"kill_process", "WRITE"},
		{"chmod_file", "WRITE"},
		{"reboot", "WRITE"},
		{"get_permissions", "READ"},
		{"confirm_order", "READ"},
		{"Read", "READ"},
		{"Grep", "READ"},
		{"", "READ"},
	}
	for _, tc := range cases {
		if got := GuessPermission(tc.tool); got != tc.want {
			t.Errorf("GuessPermission(%q) = %q, want %q", tc.tool, got, tc.want)
		}
	}
}

func TestAgentKeySanitizesInput(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"claude-code", "claude-code"},
		{"my agent!", "my_agent_"},
		{"", "default"},
		{"ÜnıcödE", "_n_c_dE"},
	}
	for _, tc := range cases {
		if got := AgentKey(tc.in); got != tc.want {
			t.Errorf("AgentKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestProjectKeyIsStableAndDistinct(t *testing.T) {
	a := ProjectKey("/home/user/project-a")
	b := ProjectKey("/home/user/project-b")
	if a != ProjectKey("/home/user/project-a") {
		t.Error("ProjectKey should be stable for the same input")
	}
	if a == b {
		t.Error("ProjectKey should differ for different inputs")
	}
	if ProjectKey("") == "" {
		t.Error("ProjectKey should never return an empty string")
	}
}

// TestProjectKeyMatchesFNV1a pins the names ProjectKey produces, so a
// change to the hash cannot silently rename existing project directories.
// The ASCII values are the ones the old hand-rolled loop produced. A
// non-ASCII path hashes differently than it did: the old loop fed the hash
// UTF-16 units, while standard FNV-1a runs over the directory's bytes.
func TestProjectKeyMatchesFNV1a(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "811c9dc5"},
		{"/home/user/project-a", "c78eeed"},
		{"/home/user/project-b", "978ea34"},
		{"/tmp/x", "ff28930c"},
		{"a", "e40c292c"},
		{"/home/user/Ünïcode", "635b7886"},
	}
	for _, tc := range cases {
		if got := ProjectKey(tc.in); got != tc.want {
			t.Errorf("ProjectKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// stubHomeLookups replaces both home lookups for one test.
func stubHomeLookups(t *testing.T, home func() (string, error), current func() (*user.User, error)) {
	t.Helper()
	oldHome, oldCurrent := userHomeDir, currentUser
	userHomeDir, currentUser = home, current
	t.Cleanup(func() { userHomeDir, currentUser = oldHome, oldCurrent })
}

func failingUserHomeDir() (string, error) { return "", errors.New("$HOME is not defined") }

func unusedCurrentUser() (*user.User, error) {
	return nil, errors.New("the account record should not be needed")
}

func TestSGDirUsesTheUserHomeDir(t *testing.T) {
	home := t.TempDir()
	stubHomeLookups(t, func() (string, error) { return home, nil }, unusedCurrentUser)
	if got, want := SGDir(), filepath.Join(home, ".solongate"); got != want {
		t.Errorf("SGDir() = %q, want %q", got, want)
	}
}

func TestSGDirFallsBackToHOMEWhenUserHomeDirFails(t *testing.T) {
	// The Windows case: os.UserHomeDir reads %USERPROFILE%, so $HOME can
	// still name the home when that is unset.
	home := t.TempDir()
	t.Setenv("HOME", home)
	stubHomeLookups(t, failingUserHomeDir, unusedCurrentUser)
	if got, want := SGDir(), filepath.Join(home, ".solongate"); got != want {
		t.Errorf("SGDir() = %q, want %q", got, want)
	}
}

func TestSGDirFallsBackToTheAccountHomeWhenNoVariableIsSet(t *testing.T) {
	// The Linux and macOS case: os.UserHomeDir is $HOME, so with $HOME unset
	// both environment lookups come back empty and only the account record
	// still knows the home.
	accountHome := t.TempDir()
	t.Setenv("HOME", "")
	stubHomeLookups(t, failingUserHomeDir, func() (*user.User, error) {
		return &user.User{HomeDir: accountHome}, nil
	})
	if got, want := SGDir(), filepath.Join(accountHome, ".solongate"); got != want {
		t.Errorf("SGDir() = %q, want %q", got, want)
	}
}

func TestEnsureSGDirCreatesDirWithMode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := EnsureSGDir(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(SGDir())
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("expected SGDir to be created as a directory")
	}
	if info.Mode().Perm() != DirMode {
		t.Errorf("dir mode = %v, want %v", info.Mode().Perm(), os.FileMode(DirMode))
	}
}

func TestProjectFlagDirIsUnderSGDirProjects(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	got := ProjectFlagDir()
	want := filepath.Join(SGDir(), "projects")
	if filepath.Dir(got) != want {
		t.Errorf("ProjectFlagDir() = %q, want parent %q", got, want)
	}
}
