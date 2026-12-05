// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package auditcmd

import (
	"bytes"
	"encoding/json"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/solongate/agent-security/packages/guard/dlp"
	"github.com/solongate/agent-security/packages/guard/guardcore"
	"github.com/solongate/agent-security/packages/policy"
	"github.com/solongate/agent-security/packages/shared"
)

func Run(args []string, redactsOutput func(agentID string) bool) (code int) {
	defer func() {
		if recover() != nil {
			code = 0
		}
	}()

	agentID := "claude-code"
	if len(args) > 0 && args[0] != "" {
		agentID = args[0]
	}
	agentName := "Claude Code"
	if len(args) > 1 && args[1] != "" {
		agentName = args[1]
	}

	raw, _ := io.ReadAll(os.Stdin)

	var probe interface{}
	if err := json.Unmarshal(raw, &probe); err != nil || probe == nil {
		return 0
	}
	fields := guardcore.RawFields(json.RawMessage(raw))

	toolName := guardcore.JsOrString(fields, "tool_name", "toolName")
	if toolName == "" {
		toolName = "unknown"
	}

	toolInputRaw := guardcore.JsOrRaw(fields, "tool_input", "toolInput", "params")
	if toolInputRaw == nil {
		toolInputRaw = json.RawMessage("{}")
	}
	var toolInputMap map[string]interface{}
	_ = json.Unmarshal(toolInputRaw, &toolInputMap)

	if toolName == "Bash" {
		if command, _ := toolInputMap["command"].(string); command != "" && bashReadsLocalAuditLog(command) {
			return 0
		}
	}

	callID := guardcore.JsOrString(fields, "tool_use_id", "toolUseId", "tool_call_id")

	guardDenied := false
	func() {
		defer func() { recover() }()
		b, err := os.ReadFile(filepath.Join(shared.ProjectFlagDir(), ".last-deny"))
		if err != nil {
			return
		}
		var flag struct {
			Tool string  `json:"tool"`
			TS   float64 `json:"ts"`
			ID   string  `json:"id"`
			FP   string  `json:"fp"`
		}
		if json.Unmarshal(b, &flag) != nil {
			return
		}
		now := float64(time.Now().UnixMilli())
		if flag.TS == 0 || now-flag.TS >= 10000 || flag.Tool != toolName {
			return
		}
		switch {
		case flag.ID != "" && callID != "":
			guardDenied = flag.ID == callID
		default:
			fp := callFingerprint(compactJSON(toolInputRaw))
			if flag.FP != "" && fp != "" {
				guardDenied = flag.FP == fp
			} else {
				guardDenied = flag.ID == "" && flag.FP == ""
			}
		}
	}()

	toolResponseRaw := guardcore.JsOrRaw(fields, "tool_response", "toolResponse")
	if toolResponseRaw == nil {
		toolResponseRaw = json.RawMessage("{}")
	}
	var toolResponseVal interface{}
	_ = json.Unmarshal(toolResponseRaw, &toolResponseVal)

	toolOutput := guardcore.JsOrString(fields, "tool_output", "toolOutput")

	resultJSONStr := ""
	if r := guardcore.JsOrRaw(fields, "result_json"); r != nil {
		var v interface{}
		_ = json.Unmarshal(r, &v)
		if s, ok := v.(string); ok {
			resultJSONStr = s
		} else {
			resultJSONStr = string(r)
		}
	}

	local, _ := guardcore.LoadLocalPolicyFile("")
	var sec *shared.Security
	if local != nil && local.HasSecurity {
		sec = local.Security
	}

	var emittedPayload []byte
	hitSeen := map[string]bool{}
	var outputHits []string
	addHit := func(name string) {
		if !hitSeen[name] {
			hitSeen[name] = true
			outputHits = append(outputHits, name)
		}
	}
	func() {
		defer func() { recover() }()
		dlpCfg := dlp.LoadRedactCfg(sec)
		if dlpCfg == nil {
			return
		}

		if trMap, ok := toolResponseVal.(map[string]interface{}); ok {
			if filenames, ok := trMap["filenames"].([]interface{}); ok {
				orig := make([]string, len(filenames))
				for i, f := range filenames {
					orig[i] = policy.JSToString(f)
				}
				masked := make([]string, len(orig))
				changed := false
				for i, f := range orig {
					for _, name := range dlp.ScanText(f, dlpCfg) {
						addHit(name)
					}
					masked[i] = dlp.RedactText(f, dlpCfg)
					if masked[i] != f {
						changed = true
					}
				}
				if changed {
					updated := cloneMap(trMap)
					maskedIface := make([]interface{}, len(masked))
					for i, m := range masked {
						maskedIface[i] = m
					}
					updated["filenames"] = maskedIface
					updated["numFiles"] = float64(len(masked))
					if _, ok := trMap["totalMatches"].(float64); ok {
						updated["totalMatches"] = float64(len(masked))
					}
					if b, err := json.Marshal(map[string]interface{}{
						"hookSpecificOutput": map[string]interface{}{
							"hookEventName":     "PostToolUse",
							"updatedToolOutput": updated,
						},
					}); err == nil {
						emittedPayload = b
					}
				}
				return
			}
		}

		base := extractOutputText(toolResponseVal, toolOutput)
		if base == nil {
			return
		}
		for _, name := range dlp.ScanText(*base, dlpCfg) {
			addHit(name)
		}
		redacted := dlp.RedactText(*base, dlpCfg)
		if redacted == *base {
			return
		}
		out := redacted
		if out == "" {
			out = "\n"
		}

		var updated interface{} = out
		if tr, ok := toolResponseVal.(map[string]interface{}); ok {
			switch {
			case isString(tr["stdout"]):
				nt := cloneMap(tr)
				nt["stdout"] = out
				updated = nt
			case isString(tr["content"]):
				nt := cloneMap(tr)
				nt["content"] = out
				updated = nt
			case isArray(tr["content"]):
				nt := cloneMap(tr)
				nt["content"] = []interface{}{map[string]interface{}{"type": "text", "text": out}}
				updated = nt
			default:
				if fm, ok := tr["file"].(map[string]interface{}); ok {
					if isString(fm["content"]) {
						nt := cloneMap(tr)
						nf := cloneMap(fm)
						nf["content"] = out
						nt["file"] = nf
						updated = nt
					}
				}
			}
		}

		if b, err := json.Marshal(map[string]interface{}{
			"hookSpecificOutput": map[string]interface{}{
				"hookEventName":     "PostToolUse",
				"updatedToolOutput": updated,
			},
		}); err == nil {
			emittedPayload = b
		}
	}()

	hasError := guardDenied
	if tr, ok := toolResponseVal.(map[string]interface{}); ok {
		if !hasError && policy.JSTruthy(tr["error"]) {
			hasError = true
		}
		if !hasError && jsToNumber(tr["exitCode"]) > 0 {
			hasError = true
		}
		if !hasError && policy.JSTruthy(tr["isError"]) {
			hasError = true
		}
	}
	if !hasError && toolOutput != "" && strings.Contains(toolOutput, `"error"`) {
		hasError = true
	}
	if !hasError && resultJSONStr != "" && strings.Contains(resultJSONStr, `"error"`) {
		hasError = true
	}

	argsSummary := map[string]interface{}{}
	for k, v := range toolInputMap {
		argsSummary[k] = capArgValue(v)
	}

	if !redactsOutput(agentID) {
		emittedPayload = nil
	}
	if emittedPayload != nil {
		_, _ = os.Stdout.Write(emittedPayload)
	}

	sessionID := guardcore.JsOrString(fields, "session_id", "sessionId", "conversation_id")
	decision := "ALLOW"
	if hasError {
		decision = "DENY"
	}
	reason := ""
	if guardDenied {
		reason = "blocked by policy guard"
	} else if hasError {
		reason = "tool returned error"
	}
	permission := shared.GuessPermission(toolName)
	evaluationTimeMs := readLastEvalMs(toolName, sessionID)

	var dlpMatches []string
	rateLimitBurst := false
	if decision == "ALLOW" {
		func() {
			defer func() { recover() }()
			argsJSON, _ := json.Marshal(argsSummary)
			dlpMatches = dlp.ScanText(string(argsJSON), dlp.LoadScanCfg(sec))
		}()
		func() {
			defer func() { recover() }()
			if len(outputHits) == 0 {
				scanCfg := dlp.LoadScanCfg(sec)
				if scanCfg != nil && sec != nil && sec.DLPObserve != nil && sec.DLPRedact == nil && sec.DLPBlock == nil {
					if base := extractOutputText(toolResponseVal, toolOutput); base != nil && *base != "" {
						for _, n := range dlp.ScanText(*base, scanCfg) {
							addHit(n)
						}
					}
				}
			}
			for _, name := range outputHits {
				found := false
				for _, m := range dlpMatches {
					if m == name {
						found = true
						break
					}
				}
				if !found {
					dlpMatches = append(dlpMatches, name)
				}
			}
		}()
		func() {
			defer func() { recover() }()
			rateLimitBurst = rateLimitObserveBurst(agentID, loadRateLimitObserveCfg(sec))
		}()
	}

	entry := map[string]interface{}{
		"ts":                 time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"tool":               toolName,
		"arguments":          argsSummary,
		"decision":           decision,
		"reason":             reason,
		"permission":         permission,
		"evaluation_time_ms": nil,
		"agent_id":           agentID,
		"agent_name":         agentName,
		"session_id":         sessionID,
	}
	if evaluationTimeMs != nil {
		entry["evaluation_time_ms"] = *evaluationTimeMs
	}
	if len(dlpMatches) > 0 {
		entry["dlp"] = dlpMatches
	}
	if rateLimitBurst {
		entry["rate_limit_burst"] = true
	}
	guardcore.WriteLocalLog(sec, entry)

	return 0
}

// argCapRunes is the rune budget shared by all strings inside one tool
// argument. Capping each string alone would let an array or object of many
// large strings still write an unbounded entry to the audit log, so the budget
// is spent across the whole argument, in a fixed key order so the output is
// deterministic. Once it is spent, remaining strings are reduced to the ellipsis.
const argCapRunes = 8000

func capArgValue(v interface{}) interface{} {
	budget := argCapRunes
	return capNested(v, &budget)
}

func capNested(v interface{}, budget *int) interface{} {
	switch t := v.(type) {
	case string:
		r := []rune(t)
		if len(r) <= *budget {
			*budget -= len(r)
			return t
		}
		keep := *budget
		*budget = 0
		return string(r[:keep]) + "…"
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, x := range t {
			out[i] = capNested(x, budget)
		}
		return out
	case map[string]interface{}:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make(map[string]interface{}, len(t))
		for _, k := range keys {
			out[k] = capNested(t[k], budget)
		}
		return out
	default:
		return v
	}
}

func isString(v interface{}) bool {
	s, ok := v.(string)
	return ok && s != ""
}

func isArray(v interface{}) bool {
	_, ok := v.([]interface{})
	return ok
}

func bashReadsLocalAuditLog(command string) bool {
	dir := filepath.Join(shared.SGDir(), "local-logs")
	file := filepath.Join(dir, "solongate-audit.jsonl")
	home, _ := os.UserHomeDir()
	for _, tok := range strings.Fields(command) {
		tok = strings.Trim(tok, "\"'`")
		if home != "" && strings.HasPrefix(tok, "~") {
			tok = filepath.Join(home, strings.TrimPrefix(tok, "~"))
		}
		clean := filepath.Clean(tok)
		if clean == dir || clean == file || strings.HasPrefix(clean, dir+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func cloneMap(m map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func extractOutputText(toolResponse interface{}, toolOutput string) *string {
	if s, ok := toolResponse.(string); ok {
		return &s
	}
	if m, ok := toolResponse.(map[string]interface{}); ok {
		if s, ok := m["stdout"].(string); ok && s != "" {
			return &s
		}
		if s, ok := m["content"].(string); ok && s != "" {
			return &s
		}
		if fm, ok := m["file"].(map[string]interface{}); ok {
			if s, ok := fm["content"].(string); ok {
				return &s
			}
		}
		if arr, ok := m["content"].([]interface{}); ok {
			var parts []string
			for _, x := range arr {
				if xm, ok := x.(map[string]interface{}); ok {
					if t, _ := xm["type"].(string); t == "text" {
						if txt, ok := xm["text"].(string); ok {
							parts = append(parts, txt)
						}
					}
				}
			}
			if joined := strings.Join(parts, "\n"); joined != "" {
				return &joined
			}
		}

		if arr, ok := m["filenames"].([]interface{}); ok {
			var parts []string
			for _, x := range arr {
				if s, ok := x.(string); ok {
					parts = append(parts, s)
				}
			}
			if joined := strings.Join(parts, "\n"); joined != "" {
				return &joined
			}
		}
	}
	if toolOutput != "" {
		return &toolOutput
	}
	return nil
}

func compactJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return string(raw)
	}
	return buf.String()
}

func callFingerprint(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return strconv.FormatUint(uint64(h.Sum32()), 16)
}
