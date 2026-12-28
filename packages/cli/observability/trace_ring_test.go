// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package observability

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// overOneMiB pads a line past the 1 MiB line cap readTraceRing used to read with.
var overOneMiB = strings.Repeat("x", 2*1024*1024)

func writeRingContent(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".eval-ring.jsonl"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func traceTools(t *testing.T, dir string) string {
	t.Helper()
	recs, err := readTraceRing(dir)
	if err != nil {
		t.Fatalf("readTraceRing: %v", err)
	}
	tools := make([]string, 0, len(recs))
	for _, r := range recs {
		tools = append(tools, r.Tool)
	}
	return strings.Join(tools, ",")
}

func TestReadTraceRingKeepsAnOversizedRecordAndTheRecordsAfterIt(t *testing.T) {
	dir := writeRingContent(t, strings.Join([]string{
		`{"ts":1000,"tool":"Bash"}`,
		`{"ts":2000,"tool":"Write","args":["` + overOneMiB + `"]}`,
		`{"ts":3000,"tool":"Read"}`,
		`{"ts":4000,"tool":"Edit"}`,
	}, "\n")+"\n")

	if got, want := traceTools(t, dir), "Edit,Read,Write,Bash"; got != want {
		t.Errorf("tools = %s, want %s", got, want)
	}
}

func TestReadTraceRingSkipsAnOversizedMalformedLine(t *testing.T) {
	dir := writeRingContent(t, strings.Join([]string{
		`{"ts":1000,"tool":"Bash"}`,
		`{"ts":2000,"tool":"Write","args":["` + overOneMiB,
		`{"ts":3000,"tool":"Read"}`,
	}, "\n"))

	if got, want := traceTools(t, dir), "Read,Bash"; got != want {
		t.Errorf("tools = %s, want %s (the malformed line skipped, the record after it kept)", got, want)
	}
}

func TestReadTraceRingReadsAnOversizedLastLineAfterCRLF(t *testing.T) {
	dir := writeRingContent(t, `{"ts":1000,"tool":"Bash"}`+"\r\n"+`{"ts":2000,"tool":"Write","args":["`+overOneMiB+`"]}`)

	if got, want := traceTools(t, dir), "Write,Bash"; got != want {
		t.Errorf("tools = %s, want %s", got, want)
	}
}
