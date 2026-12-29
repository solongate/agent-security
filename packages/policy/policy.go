// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/solongate/agent-security/packages/shared"
)

// trustLevels mirrors the trust_levels map in ConvertRulesToRego.
var trustLevels = map[string]int{
	"UNTRUSTED": 0,
	"VERIFIED":  1,
	"TRUSTED":   2,
}

const defaultTrustLevel = "TRUSTED"

func sortRulesByPriority(rules []PolicyRule) {
	effective := func(r PolicyRule) float64 {
		if r.Priority == 0 {
			return 100
		}
		return r.Priority
	}
	sort.SliceStable(rules, func(i, j int) bool { return effective(rules[i]) < effective(rules[j]) })
}

var accessFields = map[string]bool{
	"file_path": true, "path": true, "target_file": true, "notebook_path": true,
	"filename": true, "dest": true, "destination": true, "source": true, "src": true,
	"from": true, "to": true, "directory": true, "dir": true, "folder": true,
	"url": true, "urls": true, "uri": true, "href": true, "link": true, "endpoint": true,
	"absolutepath": true, "targetfile": true, "filepath": true,
}

type Input struct {
	ToolName   string                 `json:"tool_name"`
	Permission string                 `json:"permission"`
	TrustLevel string                 `json:"trust_level"`
	Arguments  map[string]interface{} `json:"arguments"`
	Paths      []string               `json:"paths"`
	Commands   []string               `json:"commands"`
	URLs       []string               `json:"urls"`
	Filenames  []string               `json:"filenames"`
}

func BuildPolicyInput(args map[string]interface{}, toolName, cwd string) Input {
	isExec := IsExecTool(toolName)

	expanded := make(map[string]interface{}, len(args)+1)
	for k, v := range args {
		expanded[k] = v
	}

	if isExec {
		for _, ref := range ReadReferencedFiles(args, cwd) {
			var kept []string
			for _, line := range strings.Split(ref.Content, "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !strings.HasPrefix(line, "#") {
					kept = append(kept, line)
				}
			}
			if len(kept) == 0 {
				continue
			}
			extra := strings.Join(kept, "; ")
			if cmd, ok := expanded["command"].(string); ok {
				expanded["command"] = cmd + "; " + extra
			} else {
				expanded["command"] = extra
			}
		}
	}

	accessArgs := expanded
	if !isExec {
		accessArgs = map[string]interface{}{}
		for k, v := range expanded {
			if accessFields[strings.ToLower(k)] {
				accessArgs[k] = v
			}
		}
	}

	in := Input{
		ToolName:   toolName,
		Permission: shared.GuessPermission(toolName),

		TrustLevel: defaultTrustLevel,
		Arguments:  expanded,
		Paths:      ExtractPaths(accessArgs, isExec),
		Commands:   ExtractCommands(expanded),
		URLs:       ExtractURLs(accessArgs),
		Filenames:  ExtractFilenames(accessArgs),
	}

	if abs := AbsolutizePaths(in.Paths, cwd); len(abs) > 0 {
		in.Paths = append(in.Paths, abs...)
	}

	if isExec {
		for _, gp := range ExpandCommandGlobs(expanded, cwd) {
			in.Paths = append(in.Paths, gp)
			if idx := strings.LastIndex(gp, "/"); idx >= 0 {
				if bn := gp[idx+1:]; bn != "" {
					in.Filenames = append(in.Filenames, bn)
				}
			} else if gp != "" {
				in.Filenames = append(in.Filenames, gp)
			}
		}
	}

	for _, sp := range ExpandSearchRoots(toolName, accessArgs, cwd) {
		in.Paths = append(in.Paths, sp)
		if idx := strings.LastIndex(sp, "/"); idx >= 0 {
			if bn := sp[idx+1:]; bn != "" {
				in.Filenames = append(in.Filenames, bn)
			}
		} else if sp != "" {
			in.Filenames = append(in.Filenames, sp)
		}
	}

	if in.Paths == nil {
		in.Paths = []string{}
	}
	if in.Commands == nil {
		in.Commands = []string{}
	}
	if in.URLs == nil {
		in.URLs = []string{}
	}
	if in.Filenames == nil {
		in.Filenames = []string{}
	}
	return in
}

func EvaluatePolicy(pol *shared.Policy, args map[string]interface{}, toolName, cwd string) string {
	if pol == nil {
		return ""
	}
	rules, ok := ParsePolicyRules(pol.Rules)
	if !ok {
		return ""
	}
	mode := "denylist"
	if pol.Mode == "whitelist" {
		mode = "whitelist"
	}

	if reason, decided := evaluateWithOPA(rules, mode, args, toolName, cwd); decided {
		return reason
	}

	return FallbackEvaluate(rules, mode, args, toolName)
}

func evaluateWithOPA(rules []PolicyRule, mode string, args map[string]interface{}, toolName, cwd string) (string, bool) {
	src := ConvertRulesToRego(rules)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	query, err := rego.New(
		rego.Query("data.solongate.policy.decision"),
		rego.Module("policy.rego", src),
	).PrepareForEval(ctx)
	if err != nil {
		return "", false
	}

	rs, err := query.Eval(ctx, rego.EvalInput(BuildPolicyInput(args, toolName, cwd)))
	if err != nil || len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return "", false
	}
	decision, _ := rs[0].Expressions[0].Value.(map[string]interface{})
	effect, _ := decision["effect"].(string)
	if effect == "" {

		return "", true
	}
	reason, _ := decision["reason"].(string)
	matched := decision["matched_rule"] != nil

	if mode == "denylist" {
		if effect == "DENY" && matched {
			return opaReason(reason, "Blocked by policy"), true
		}
		return "", true
	}

	switch {
	case effect == "DENY" && matched:
		return opaReason(reason, "Blocked by policy"), true
	case effect == "REVIEW" && matched:
		return "", true
	case effect == "ALLOW" && matched:
		return "", true
	}
	return opaReason(reason, "Blocked by policy: no ALLOW rule matched"), true
}

func opaReason(reason, fallback string) string {
	if reason == "" {
		reason = fallback
	}
	return "[SolonGate OPA] " + reason
}

// matchToolPattern mirrors generateToolPatternCondition's case-sensitive
// semantics: a single leading and/or trailing "*" is a wildcard, anything
// else must match input.tool_name exactly. Tool names are case-sensitive
// identifiers (Bash, Read, Edit), unlike the filename/url/command patterns
// MatchGlob is used for, so this does not fold case.
func matchToolPattern(toolName, pattern string) bool {
	startsWithStar := strings.HasPrefix(pattern, "*")
	endsWithStar := strings.HasSuffix(pattern, "*")

	switch {
	case startsWithStar && endsWithStar:
		return strings.Contains(toolName, pattern[1:len(pattern)-1])
	case endsWithStar:
		return strings.HasPrefix(toolName, pattern[:len(pattern)-1])
	case startsWithStar:
		return strings.HasSuffix(toolName, pattern[1:])
	}
	return toolName == pattern
}

func MatchGlob(str, pattern string) bool {
	if pattern == "*" {
		return true
	}
	s := strings.ToLower(str)
	p := strings.ToLower(pattern)
	if s == p {
		return true
	}
	if !strings.Contains(p, "*") {
		return false
	}

	parts := strings.Split(p, "*")

	if parts[0] != "" {
		if !strings.HasPrefix(s, parts[0]) {
			return false
		}
		s = s[len(parts[0]):]
	}

	for _, part := range parts[1 : len(parts)-1] {
		if part == "" {
			continue
		}
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}

	if last := parts[len(parts)-1]; last != "" {
		return strings.HasSuffix(s, last)
	}
	return true
}

func PathPatternRegex(pattern string) string {
	g := strings.ToLower(strings.ReplaceAll(pattern, `\`, "/"))
	leading := strings.HasPrefix(g, "*")
	trailing := strings.HasSuffix(g, "*")
	core := strings.Trim(g, "*")

	if leading {
		core = strings.TrimPrefix(core, "/")
	}
	core = strings.TrimSuffix(core, "/")
	if core == "" {
		return `^.*$`
	}

	var b strings.Builder
	if leading {
		b.WriteString(`(?:^|.*/)`)
	} else {
		b.WriteString(`^`)
	}
	for _, r := range core {
		switch {
		case r == '*':
			b.WriteString(`[^/]*`)
		case r == '?':
			b.WriteString(`[^/]`)
		case strings.ContainsRune(`\.+()|[]{}^$`, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	if trailing {
		b.WriteString(`(?:/.*)?$`)
	} else {
		b.WriteString(`$`)
	}
	return b.String()
}

var (
	pathRegexMu    sync.Mutex
	pathRegexCache = map[string]*regexp.Regexp{}
)

func pathRegexFor(pattern string) *regexp.Regexp {
	pathRegexMu.Lock()
	defer pathRegexMu.Unlock()
	if re, ok := pathRegexCache[pattern]; ok {
		return re
	}
	re, err := regexp.Compile(PathPatternRegex(pattern))
	if err != nil {
		re = nil
	}
	pathRegexCache[pattern] = re
	return re
}

func MatchPathGlob(path, pattern string) bool {
	re := pathRegexFor(pattern)
	if re == nil {
		return false
	}
	return re.MatchString(strings.ToLower(strings.ReplaceAll(path, `\`, "/")))
}

func permissionApplies(rule PolicyRule, toolName string) bool {
	if !JSTruthy(rule.Permission) {
		return true
	}
	var perms []string
	switch t := rule.Permission.(type) {
	case string:
		perms = []string{t}
	case []interface{}:
		for _, v := range t {
			perms = append(perms, JSToString(v))
		}
	default:
		perms = []string{JSToString(rule.Permission)}
	}
	if len(perms) == 0 {
		return true
	}
	guessed := shared.GuessPermission(toolName)
	for _, p := range perms {
		if p == guessed {
			return true
		}
	}
	return false
}

func patternsOf(c *ListConstraints) []string {
	if c == nil {
		return nil
	}
	if len(c.Denied) > 0 {
		return c.Denied
	}
	if len(c.Allowed) > 0 {
		return c.Allowed
	}
	return nil
}

func pathPatternsOf(c *PathConstraintSet) []string {
	if c == nil {
		return nil
	}
	if len(c.Denied) > 0 {
		return c.Denied
	}
	if len(c.Allowed) > 0 {
		return c.Allowed
	}
	return nil
}

func trustLevelMeets(actual, minimum string) bool {
	if minimum == "" {
		return true
	}
	actualRank, ok := trustLevels[actual]
	if !ok {
		return false
	}
	minRank, ok := trustLevels[minimum]
	if !ok {
		return false
	}
	return actualRank >= minRank
}

func argValuesEqual(a, b interface{}) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if sa, ok := a.(string); ok {
		sb, ok := b.(string)
		return ok && sa == sb
	}
	if ba, ok := a.(bool); ok {
		bb, ok := b.(bool)
		return ok && ba == bb
	}
	if fa, ok := a.(float64); ok {
		fb, ok := b.(float64)
		return ok && fa == fb
	}
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// regoCompareNumber mirrors OPA Rego's cross-type total order
// (null < bool < number < string < array < object) for numeric comparisons.
func regoCompareNumber(val interface{}, target float64) int {
	if val == nil {
		return -1
	}
	if _, ok := val.(bool); ok {
		return -1
	}
	if f, ok := val.(float64); ok {
		switch {
		case f < target:
			return -1
		case f > target:
			return 1
		default:
			return 0
		}
	}
	return 1
}

// matchArgumentConstraints mirrors generateArgumentConstraintConditions in
// rego.go. Every condition across all keys and operators is ANDed. It returns
// hasConds=false when constraints carries no active conditions, hasConds=true
// and hit!=nil when every condition matches, and hasConds=true and hit==nil
// when at least one condition fails.
func matchArgumentConstraints(constraints, args map[string]interface{}) (hasConds bool, hit *ruleHit) {
	if len(constraints) == 0 {
		return false, nil
	}
	keys := make([]string, 0, len(constraints))
	for k := range constraints {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var firstVal, firstPat string
	record := func(key string, val interface{}, pat string) {
		if firstPat != "" {
			return
		}
		v := key + "=" + JSToString(val)
		if len(v) > 60 {
			v = v[:60]
		}
		firstVal = v
		firstPat = pat
	}

	failed := false
	for _, key := range keys {
		constraint := constraints[key]

		if s, ok := constraint.(string); ok {
			hasConds = true
			if failed {
				continue
			}
			val, exists := args[key]
			if !exists {
				failed = true
				continue
			}
			if s == "*" {
				// In Rego, a bare reference succeeds iff defined and not false.
				if b, isBool := val.(bool); isBool && !b {
					failed = true
					continue
				}
				record(key, val, key+"=*")
			} else {
				vs, isStr := val.(string)
				if !isStr || vs != s {
					failed = true
					continue
				}
				record(key, val, key+"="+s)
			}
			continue
		}

		ops, ok := constraint.(map[string]interface{})
		if !ok {
			continue
		}

		checkOp := func(op string, eval func(val interface{}) bool) {
			hasConds = true
			if failed {
				return
			}
			// In Rego, referencing a missing input key fails the rule body
			// even under negation (not contains(...) / not (... in {...})).
			val, exists := args[key]
			if !exists || !eval(val) {
				failed = true
				return
			}
			record(key, val, key+" "+op)
		}

		strOp := func(name string, match func(s, target string) bool) {
			target, ok := ops[name].(string)
			if !ok {
				return
			}
			checkOp(name, func(val interface{}) bool {
				s, isStr := val.(string)
				return isStr && match(s, target)
			})
		}
		negStrOp := func(name string, match func(s, target string) bool) {
			target, ok := ops[name].(string)
			if !ok {
				return
			}
			checkOp(name, func(val interface{}) bool {
				s, isStr := val.(string)
				return !isStr || !match(s, target)
			})
		}
		setOp := func(name string, negate bool) {
			arr, ok := ops[name].([]interface{})
			if !ok {
				return
			}
			checkOp(name, func(val interface{}) bool {
				found := false
				for _, elem := range arr {
					if argValuesEqual(val, elem) {
						found = true
						break
					}
				}
				if negate {
					return !found
				}
				return found
			})
		}
		numOp := func(name string, cmpOk func(cmp int) bool) {
			target, ok := ops[name].(float64)
			if !ok {
				return
			}
			checkOp(name, func(val interface{}) bool {
				return cmpOk(regoCompareNumber(val, target))
			})
		}

		strOp("$contains", strings.Contains)
		negStrOp("$notContains", strings.Contains)
		strOp("$startsWith", strings.HasPrefix)
		strOp("$endsWith", strings.HasSuffix)
		setOp("$in", false)
		setOp("$notIn", true)
		numOp("$gt", func(c int) bool { return c > 0 })
		numOp("$lt", func(c int) bool { return c < 0 })
		numOp("$gte", func(c int) bool { return c >= 0 })
		numOp("$lte", func(c int) bool { return c <= 0 })
	}

	if !hasConds || failed {
		return hasConds, nil
	}
	return true, &ruleHit{"argument", firstVal, firstPat}
}

type ruleHit struct{ kind, value, pattern string }

func ruleMatches(rule PolicyRule, args map[string]interface{}, isExec bool, toolName string) *ruleHit {
	// ToolPattern scopes the rule to a tool, with the same glob semantics the
	// Rego path generates (generateToolPatternCondition): * at either end is a
	// wildcard, otherwise an exact tool name. Empty or "*" matches all tools.
	// Without this gate the fallback path fired rules for tools they were
	// never scoped to — an ALLOW rule for Read could authorize Bash (#208).
	if rule.ToolPattern != "" && rule.ToolPattern != "*" && !matchToolPattern(toolName, rule.ToolPattern) {
		return nil
	}
	// MinimumTrustLevel gates the entire rule just like generateConditions in
	// rego.go; treating it as an OR branch would make the default "UNTRUSTED"
	// value fire every rule regardless of its other constraints.
	if rule.MinimumTrustLevel != "" && !trustLevelMeets(defaultTrustLevel, rule.MinimumTrustLevel) {
		return nil
	}
	hasOtherConstraint := false
	if pats := patternsOf(rule.FilenameConstraints); pats != nil {
		hasOtherConstraint = true
		for _, fn := range ExtractFilenames(args) {
			for _, pat := range pats {
				if MatchGlob(fn, pat) {
					return &ruleHit{"filename", fn, pat}
				}
			}
		}
	}
	if pats := patternsOf(rule.URLConstraints); pats != nil {
		hasOtherConstraint = true
		for _, u := range ExtractURLs(args) {
			for _, pat := range pats {
				if MatchGlob(u, pat) {
					return &ruleHit{"URL", u, pat}
				}
			}
		}
	}
	if pats := patternsOf(rule.CommandConstraints); pats != nil {
		hasOtherConstraint = true
		for _, cmd := range ExtractCommands(args) {
			for _, pat := range pats {
				if MatchGlob(cmd, pat) {
					v := cmd
					if len(v) > 60 {
						v = v[:60]
					}
					return &ruleHit{"command", v, pat}
				}
			}
		}
	}
	if pats := pathPatternsOf(rule.PathConstraints); pats != nil {
		hasOtherConstraint = true
		for _, p := range ExtractPaths(args, isExec) {
			for _, pat := range pats {
				if MatchPathGlob(p, pat) {
					return &ruleHit{"path", p, pat}
				}
			}
		}
	}
	hasArgConds, argHit := matchArgumentConstraints(rule.ArgumentConstraints, args)
	if hasArgConds {
		hasOtherConstraint = true
		if argHit != nil {
			return argHit
		}
	}
	if !hasOtherConstraint && rule.MinimumTrustLevel != "" {
		return &ruleHit{"trust level", defaultTrustLevel, rule.MinimumTrustLevel}
	}
	return nil
}

// allowRuleMatches is the ALLOW counterpart of ruleMatches. The Rego compiler ANDs an ALLOW rule's
// constraints: a request is allowed only when every constraint kind the rule sets is satisfied. Any
// single hit is enough for a DENY rule, which is why ruleMatches ORs them and must stay that way.
func allowRuleMatches(rule PolicyRule, args map[string]interface{}, isExec bool, toolName string) bool {
	if rule.ToolPattern != "" && rule.ToolPattern != "*" && !matchToolPattern(toolName, rule.ToolPattern) {
		return false
	}
	if rule.MinimumTrustLevel != "" && !trustLevelMeets(defaultTrustLevel, rule.MinimumTrustLevel) {
		return false
	}
	checks := []struct {
		present bool
		only    PolicyRule
	}{
		{patternsOf(rule.FilenameConstraints) != nil, PolicyRule{ToolPattern: rule.ToolPattern, FilenameConstraints: rule.FilenameConstraints}},
		{patternsOf(rule.URLConstraints) != nil, PolicyRule{ToolPattern: rule.ToolPattern, URLConstraints: rule.URLConstraints}},
		{patternsOf(rule.CommandConstraints) != nil, PolicyRule{ToolPattern: rule.ToolPattern, CommandConstraints: rule.CommandConstraints}},
		{pathPatternsOf(rule.PathConstraints) != nil, PolicyRule{ToolPattern: rule.ToolPattern, PathConstraints: rule.PathConstraints}},
	}
	constrained := false
	for _, c := range checks {
		if !c.present {
			continue
		}
		constrained = true
		if ruleMatches(c.only, args, isExec, toolName) == nil {
			return false
		}
	}
	hasArgConds, argHit := matchArgumentConstraints(rule.ArgumentConstraints, args)
	if hasArgConds {
		constrained = true
		if argHit == nil {
			return false
		}
	}
	if !constrained {
		return rule.MinimumTrustLevel != ""
	}
	return true
}

func FallbackEvaluate(rules []PolicyRule, mode string, args map[string]interface{}, toolName string) string {
	isExec := IsExecTool(toolName)

	var denyRules []PolicyRule
	for _, r := range rules {
		if r.enabled() && r.Effect == "DENY" && permissionApplies(r, toolName) {
			denyRules = append(denyRules, r)
		}
	}
	sortRulesByPriority(denyRules)
	for _, rule := range denyRules {
		if m := ruleMatches(rule, args, isExec, toolName); m != nil {
			return "Blocked by policy: " + m.kind + ` "` + m.value + `" matches "` + m.pattern + `"`
		}
	}

	if mode != "whitelist" {
		return ""
	}

	var allowRules []PolicyRule
	for _, r := range rules {
		if r.enabled() && r.Effect == "ALLOW" && permissionApplies(r, toolName) {
			allowRules = append(allowRules, r)
		}
	}
	if len(allowRules) == 0 {
		name := toolName
		if name == "" {
			name = "this tool"
		}
		return "Blocked by policy: strict whitelist mode is on and no ALLOW rule applies to " + name
	}
	for _, rule := range allowRules {
		if allowRuleMatches(rule, args, isExec, toolName) {
			return ""
		}
	}
	return "Blocked by policy: strict whitelist mode, request does not match any ALLOW rule"
}
