// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package auditcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/solongate/agent-security/packages/guard/ratelimit"
	"github.com/solongate/agent-security/packages/shared"
)

func loadRateLimitObserveCfg(sec *shared.Security) *shared.RateLimit {
	if sec == nil {
		return nil
	}
	return sec.RateLimitObserve
}

func rateLimitObserveBurst(agentKey string, limits *shared.RateLimit) bool {
	return ratelimit.Observe(agentKey, limits)
}

func readLastEvalMs(toolName, sessionID string) *float64 {
	dir := shared.ProjectFlagDir()
	if v := readEvalRing(dir, sessionID); v != nil {
		return v
	}
	return readLastEvalFlag(dir, toolName, sessionID)
}

// evalRingTail is how much of the end of the ring readEvalRing reads. The
// guard appends a record to the ring on every call and nothing trims it, so
// reading the whole file made each audit slower the longer the project had
// been in use. Only records from the last 2.5 seconds count, and they are the
// newest lines.
const evalRingTail = 64 * 1024

func readEvalRing(dir, sessionID string) (result *float64) {
	defer func() { recover() }()
	b, err := readRingTail(filepath.Join(dir, ".eval-ring.jsonl"), evalRingTail)
	if err != nil {
		return nil
	}
	now := float64(time.Now().UnixMilli())
	var recent []float64
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		var r struct {
			MS      *float64 `json:"ms"`
			TS      *float64 `json:"ts"`
			Session string   `json:"session"`
		}
		if json.Unmarshal([]byte(line), &r) != nil || r.MS == nil || r.TS == nil {
			continue
		}
		if now-*r.TS > 2500 {
			continue
		}
		if r.Session != "" && sessionID != "" && r.Session != sessionID {
			continue
		}
		recent = append(recent, *r.MS)
	}
	if len(recent) == 0 {
		return nil
	}
	sum := 0.0
	for _, v := range recent {
		sum += v
	}
	avg := math.Round(math.Max(0, sum/float64(len(recent))))
	return &avg
}

// readRingTail returns the whole lines in the last n bytes of file. It reads
// from one byte earlier and drops everything up to the first newline, so a
// line the window cuts is skipped and a line that starts exactly where the
// window opens is kept.
func readRingTail(file string, n int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() <= n {
		return io.ReadAll(f)
	}
	b, err := io.ReadAll(io.NewSectionReader(f, st.Size()-n-1, n+1))
	if err != nil {
		return nil, err
	}
	return b[bytes.IndexByte(b, '\n')+1:], nil
}

func readLastEvalFlag(dir, toolName, sessionID string) (result *float64) {
	defer func() { recover() }()
	b, err := os.ReadFile(filepath.Join(dir, ".last-eval"))
	if err != nil {
		return nil
	}
	var c struct {
		MS      *float64 `json:"ms"`
		TS      *float64 `json:"ts"`
		Tool    *string  `json:"tool"`
		Session string   `json:"session"`
	}
	if json.Unmarshal(b, &c) != nil || c.MS == nil || c.TS == nil {
		return nil
	}
	now := float64(time.Now().UnixMilli())
	if c.Tool != nil {
		if *c.Tool != toolName {
			return nil
		}
		if c.Session != "" && sessionID != "" && c.Session != sessionID {
			return nil
		}
		if now-*c.TS > 2*3600*1000 {
			return nil
		}
		v := math.Round(math.Max(0, *c.MS))
		return &v
	}
	if now-*c.TS < 30000 {
		v := math.Round(math.Max(0, *c.MS))
		return &v
	}
	return nil
}

func jsToNumber(v interface{}) float64 {
	switch t := v.(type) {
	case nil:
		return 0
	case float64:
		return t
	case bool:
		if t {
			return 1
		}
		return 0
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f
		}
		return math.NaN()
	default:
		return math.NaN()
	}
}