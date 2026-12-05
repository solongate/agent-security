// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// runSignRelease runs main() in a child process with the given key in the
// environment, and returns its stderr and exit code.
func runSignRelease(t *testing.T, key string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess", "--")
	cmd.Env = append(os.Environ(), "SIGN_RELEASE_HELPER=1", "RELEASE_SIGNING_KEY="+key)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return stderr.String(), code
}

// TestHelperProcess is not a real test: it is re-executed by the tests above
// and runs main() with fixed arguments.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("SIGN_RELEASE_HELPER") != "1" {
		return
	}
	os.Args = []string{"sign-release", "v1.0.0", "0123456789abcdef"}
	main()
	os.Exit(0)
}

func TestWrongLengthKeyIsReportedWithSize(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("too-short"))
	stderr, code := runSignRelease(t, key)
	if code == 0 {
		t.Fatalf("expected non-zero exit, got 0; stderr=%q", stderr)
	}
	if !strings.Contains(stderr, "decoded to 9 bytes, want 64") {
		t.Fatalf("expected stderr to report the decoded size and wanted size, got %q", stderr)
	}
}
