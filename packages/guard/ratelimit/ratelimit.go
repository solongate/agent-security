// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package ratelimit

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/solongate/agent-security/packages/shared"
)

const (
	rlStamp   = 13
	rlToken   = 10
	rlRecord  = rlStamp + rlToken + 1
	rlMaxRead = 1 << 20
	rlMaxFile = 4 << 20
	dayMs     = 86400000
)

type rlWindow struct {
	Key   string
	Ms    int64
	Label string
}

var rlWindows = []rlWindow{
	{"perDay", dayMs, "day"},
	{"perHour", 3600000, "hour"},
	{"perMinute", 60000, "minute"},
}

type rlEntry struct {
	ms    int64
	token string
}

func rlNewToken() string {
	var b [rlToken / 2]byte
	if _, err := rand.Read(b[:]); err != nil {

		return "0000000000"
	}
	return hex.EncodeToString(b[:])
}

func Check(agent string, limits *shared.RateLimit) string {
	if limits == nil {
		return ""
	}
	return check(filepath.Join(shared.SGDir(), ".ratelimit-"+shared.AgentKey(agent)+".v2.log"), limits)
}

// Observe records a call in the detect-mode log and reports whether it went
// over one of the limits. It keeps its own log, apart from Check's, and uses
// the same append-then-count scheme, so concurrent calls never drop each
// other's records.
func Observe(agent string, limits *shared.RateLimit) bool {
	if limits == nil {
		return false
	}
	return check(filepath.Join(shared.SGDir(), ".ratelimit-observe-"+shared.AgentKey(agent)+".v2.log"), limits) != ""
}

func check(file string, limits *shared.RateLimit) string {
	dir := filepath.Dir(file)
	now := time.Now().UnixMilli()

	if err := os.MkdirAll(dir, shared.DirMode); err != nil {
		return ""
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, shared.FileMode)
	if err != nil {
		return ""
	}
	token := rlNewToken()
	_, werr := f.WriteString(rlFormat(now, token))
	f.Close()
	if werr != nil {
		return ""
	}

	// Size and read must come from the same file. Another process may compact
	// (rename a smaller file over this one) at any moment, so measure the open
	// descriptor, not the path: a separate Stat could see the old, larger file
	// while the Open binds to the new, smaller one.
	rf, err := os.Open(file)
	if err != nil {
		return ""
	}
	st, err := rf.Stat()
	if err != nil {
		rf.Close()
		return ""
	}
	size := st.Size()
	from := size - rlMaxRead
	if from < 0 {
		from = 0
	}
	from -= from % rlRecord

	buf := make([]byte, size-from)
	n, _ := rf.ReadAt(buf, from)
	// Close before compact: Windows cannot rename over a file that is open.
	rf.Close()
	buf = buf[:n]

	entries := make([]rlEntry, 0, len(buf)/rlRecord)
	mine := -1
	for i := 0; i+rlRecord <= len(buf); i += rlRecord {
		t, err := strconv.ParseInt(string(buf[i:i+rlStamp]), 10, 64)
		if err != nil || now-t >= dayMs {
			continue
		}
		e := rlEntry{ms: t, token: string(buf[i+rlStamp : i+rlStamp+rlToken])}
		if e.token == token && mine < 0 {
			mine = len(entries)
		}
		entries = append(entries, e)
	}

	// Compact whatever the verdict. Every call appends its record, refused
	// ones included, so compacting only on calls that get through would let
	// the log of an agent stuck at its limit grow for as long as it retries.
	if size > rlMaxFile {
		compact(file, entries)
	}
	return rlExceeded(entries, mine, now, limits)
}

// rlFormat renders one log record: the millisecond stamp zero-padded to
// rlStamp digits, then the token, then a newline. The reader slices the file
// at fixed offsets, so a record of any other width would shift every record
// after it and corrupt the count.
func rlFormat(ms int64, token string) string {
	stamp := strconv.FormatInt(ms, 10)
	for len(stamp) < rlStamp {
		stamp = "0" + stamp
	}
	return stamp + token + "\n"
}

// rlExceeded returns the block reason for the first window, widest first, that
// this call would push over its limit, or "" if none. It does no I/O so the
// window arithmetic can be tested without a log file.
//
// mine is the index in entries of this call's own record, or -1 if it was not
// found in the part of the log that was read. When found, only the records
// before it count, so two calls racing at the limit cannot both see room;
// when not found, the call's own record is somewhere in entries, so the cap
// is exceeded one record sooner.
func rlExceeded(entries []rlEntry, mine int, now int64, limits *shared.RateLimit) string {
	for _, w := range rlWindows {
		limit := rlLimitFor(limits, w.Key)
		if limit <= 0 {
			continue
		}
		var count int
		if mine >= 0 {
			for _, e := range entries[:mine] {
				if now-e.ms < w.Ms {
					count++
				}
			}
			if count >= limit {
				return rlReason(limit, w.Label)
			}
			continue
		}

		for _, e := range entries {
			if now-e.ms < w.Ms {
				count++
			}
		}
		if count > limit {
			return rlReason(limit, w.Label)
		}
	}
	return ""
}

func rlReason(limit int, label string) string {
	return "Security layer (rate limit): exceeded " + strconv.Itoa(limit) +
		" calls/" + label + " for this agent. Blocked by SolonGate (rate limit). Edit ~/.solongate/policy.json to review or adjust it."
}

func rlLimitFor(r *shared.RateLimit, key string) int {
	switch key {
	case "perDay":
		return r.PerDay
	case "perHour":
		return r.PerHour
	case "perMinute":
		return r.PerMinute
	}
	return 0
}

func compact(file string, entries []rlEntry) {
	tmp := file + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	var out []byte
	for _, e := range entries {
		out = append(out, rlFormat(e.ms, e.token)...)
	}
	if os.WriteFile(tmp, out, shared.FileMode) == nil {
		_ = os.Rename(tmp, file)
	}
}
