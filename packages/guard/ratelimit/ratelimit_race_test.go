// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package ratelimit

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/solongate/agent-security/packages/shared"
)

// A compaction by another process can replace the log between this process
// measuring it and opening it. The call must still count the records it reads
// from the replacement, not come back empty and allow the call.
//
// A background goroutine stands in for the other process: it keeps renaming a
// large log and a small compacted log over the path, so some calls land
// between their size measurement and their open.
func TestRateLimitCheckSurvivesLogReplacedMidCall(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "log")
	now := time.Now().UnixMilli()
	recent := rlFormat(now-1000, "aaaaaaaaaa")
	stale := rlFormat(now-2*dayMs, "bbbbbbbbbb")

	// Large enough that the reader starts past the beginning of the file.
	var big bytes.Buffer
	for big.Len() <= rlMaxRead+rlMaxFile/4 {
		big.WriteString(stale)
	}
	big.WriteString(recent + recent + recent)
	bigSrc := filepath.Join(dir, "big.src")
	smallSrc := filepath.Join(dir, "small.src")
	if err := os.WriteFile(bigSrc, big.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smallSrc, []byte(recent+recent+recent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, big.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			src := bigSrc
			if i%2 == 1 {
				src = smallSrc
			}
			tmp := filepath.Join(dir, "swap.tmp")
			_ = os.Remove(tmp)
			if os.Link(src, tmp) == nil {
				_ = os.Rename(tmp, file)
			}
		}
	}()
	defer func() {
		close(stop)
		<-done
	}()

	limits := &shared.RateLimit{Mode: "block", PerMinute: 2}
	for i := 0; i < 300; i++ {
		if got := check(file, limits); got == "" {
			t.Fatalf("three calls in the last minute under a limit of 2 were allowed; want a rate-limit reason (call %d)", i)
		}
	}
}
