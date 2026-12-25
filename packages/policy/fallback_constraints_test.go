// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package policy

import (
	"testing"
)

func TestFallbackEvaluateArgumentConstraintsIssue195Repro(t *testing.T) {
	rules := []PolicyRule{{
		ID:                  "deny-danger",
		Effect:              "DENY",
		ToolPattern:         "*",
		Enabled:             boolPtr(true),
		ArgumentConstraints: map[string]interface{}{"danger": "yes"},
	}}

	if got := FallbackEvaluate(rules, "denylist", map[string]interface{}{"danger": "yes"}, "Bash"); got == "" {
		t.Fatal("DENY rule with argumentConstraints {danger: yes} allowed danger=yes in FallbackEvaluate")
	}
	if got := FallbackEvaluate(rules, "denylist", map[string]interface{}{"danger": "no"}, "Bash"); got != "" {
		t.Errorf("DENY rule with argumentConstraints {danger: yes} blocked danger=no: %q", got)
	}
	if got := FallbackEvaluate(rules, "denylist", map[string]interface{}{}, "Bash"); got != "" {
		t.Errorf("DENY rule with argumentConstraints {danger: yes} blocked missing danger: %q", got)
	}
}

func TestFallbackAndOPAParityArgumentConstraints(t *testing.T) {
	cases := []struct {
		name        string
		constraints map[string]interface{}
		toolArgs    map[string]interface{}
		wantDeny    bool
	}{
		// Bare string equality (case-sensitive)
		{"eq match", map[string]interface{}{"env": "prod"}, map[string]interface{}{"env": "prod"}, true},
		{"eq wrong value", map[string]interface{}{"env": "prod"}, map[string]interface{}{"env": "dev"}, false},
		{"eq wrong case", map[string]interface{}{"env": "prod"}, map[string]interface{}{"env": "PROD"}, false},
		{"eq missing key", map[string]interface{}{"env": "prod"}, map[string]interface{}{}, false},
		{"eq wrong type bool", map[string]interface{}{"env": "true"}, map[string]interface{}{"env": true}, false},
		{"eq wrong type num", map[string]interface{}{"env": "1"}, map[string]interface{}{"env": float64(1)}, false},

		// Bare wildcard "*" (Rego truthiness: defined and not false)
		{"star string", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": "yes"}, true},
		{"star empty string", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": ""}, true},
		{"star true", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": true}, true},
		{"star false", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": false}, false},
		{"star zero", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": float64(0)}, true},
		{"star null", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": nil}, true},
		{"star empty slice", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": []interface{}{}}, true},
		{"star empty map", map[string]interface{}{"flag": "*"}, map[string]interface{}{"flag": map[string]interface{}{}}, true},
		{"star missing", map[string]interface{}{"flag": "*"}, map[string]interface{}{}, false},

		// $contains
		{"contains match", map[string]interface{}{"msg": map[string]interface{}{"$contains": "secret"}}, map[string]interface{}{"msg": "my secret key"}, true},
		{"contains case sensitive", map[string]interface{}{"msg": map[string]interface{}{"$contains": "secret"}}, map[string]interface{}{"msg": "my SECRET key"}, false},
		{"contains no match", map[string]interface{}{"msg": map[string]interface{}{"$contains": "secret"}}, map[string]interface{}{"msg": "public"}, false},
		{"contains missing", map[string]interface{}{"msg": map[string]interface{}{"$contains": "secret"}}, map[string]interface{}{}, false},
		{"contains non-string", map[string]interface{}{"msg": map[string]interface{}{"$contains": "1"}}, map[string]interface{}{"msg": float64(123)}, false},

		// $notContains (in Rego, referencing a missing key fails the rule body even under negation)
		{"notContains match", map[string]interface{}{"msg": map[string]interface{}{"$notContains": "safe"}}, map[string]interface{}{"msg": "danger"}, true},
		{"notContains case sensitive", map[string]interface{}{"msg": map[string]interface{}{"$notContains": "safe"}}, map[string]interface{}{"msg": "SAFE"}, true},
		{"notContains blocked", map[string]interface{}{"msg": map[string]interface{}{"$notContains": "safe"}}, map[string]interface{}{"msg": "this is safe"}, false},
		{"notContains missing", map[string]interface{}{"msg": map[string]interface{}{"$notContains": "safe"}}, map[string]interface{}{}, false},
		{"notContains non-string", map[string]interface{}{"msg": map[string]interface{}{"$notContains": "1"}}, map[string]interface{}{"msg": float64(123)}, true},

		// $startsWith
		{"startsWith match", map[string]interface{}{"target": map[string]interface{}{"$startsWith": "prod-"}}, map[string]interface{}{"target": "prod-db"}, true},
		{"startsWith case sensitive", map[string]interface{}{"target": map[string]interface{}{"$startsWith": "prod-"}}, map[string]interface{}{"target": "PROD-db"}, false},
		{"startsWith middle", map[string]interface{}{"target": map[string]interface{}{"$startsWith": "prod-"}}, map[string]interface{}{"target": "pre-prod-db"}, false},
		{"startsWith missing", map[string]interface{}{"target": map[string]interface{}{"$startsWith": "prod-"}}, map[string]interface{}{}, false},
		{"startsWith non-string", map[string]interface{}{"target": map[string]interface{}{"$startsWith": "1"}}, map[string]interface{}{"target": float64(10)}, false},

		// $endsWith
		{"endsWith match", map[string]interface{}{"target": map[string]interface{}{"$endsWith": ".prod"}}, map[string]interface{}{"target": "api.prod"}, true},
		{"endsWith case sensitive", map[string]interface{}{"target": map[string]interface{}{"$endsWith": ".prod"}}, map[string]interface{}{"target": "api.PROD"}, false},
		{"endsWith middle", map[string]interface{}{"target": map[string]interface{}{"$endsWith": ".prod"}}, map[string]interface{}{"target": "api.prod.local"}, false},
		{"endsWith missing", map[string]interface{}{"target": map[string]interface{}{"$endsWith": ".prod"}}, map[string]interface{}{}, false},
		{"endsWith non-string", map[string]interface{}{"target": map[string]interface{}{"$endsWith": "0"}}, map[string]interface{}{"target": float64(10)}, false},

		// $in
		{"in string match", map[string]interface{}{"env": map[string]interface{}{"$in": []interface{}{"prod", "staging"}}}, map[string]interface{}{"env": "prod"}, true},
		{"in string no match", map[string]interface{}{"env": map[string]interface{}{"$in": []interface{}{"prod", "staging"}}}, map[string]interface{}{"env": "dev"}, false},
		{"in string case sensitive", map[string]interface{}{"env": map[string]interface{}{"$in": []interface{}{"prod"}}}, map[string]interface{}{"env": "PROD"}, false},
		{"in num match", map[string]interface{}{"port": map[string]interface{}{"$in": []interface{}{float64(22), float64(3306)}}}, map[string]interface{}{"port": float64(22)}, true},
		{"in num no match", map[string]interface{}{"port": map[string]interface{}{"$in": []interface{}{float64(22), float64(3306)}}}, map[string]interface{}{"port": float64(80)}, false},
		{"in num type mismatch", map[string]interface{}{"port": map[string]interface{}{"$in": []interface{}{float64(22)}}}, map[string]interface{}{"port": "22"}, false},
		{"in bool match", map[string]interface{}{"force": map[string]interface{}{"$in": []interface{}{true}}}, map[string]interface{}{"force": true}, true},
		{"in null match", map[string]interface{}{"val": map[string]interface{}{"$in": []interface{}{nil}}}, map[string]interface{}{"val": nil}, true},
		{"in object match", map[string]interface{}{"cfg": map[string]interface{}{"$in": []interface{}{map[string]interface{}{"a": float64(1), "b": "x"}}}}, map[string]interface{}{"cfg": map[string]interface{}{"b": "x", "a": float64(1)}}, true},
		{"in empty set", map[string]interface{}{"env": map[string]interface{}{"$in": []interface{}{}}}, map[string]interface{}{"env": "prod"}, false},
		{"in missing key", map[string]interface{}{"env": map[string]interface{}{"$in": []interface{}{"prod"}}}, map[string]interface{}{}, false},

		// $notIn (missing key fails the rule body in Rego even under negation)
		{"notIn no match", map[string]interface{}{"env": map[string]interface{}{"$notIn": []interface{}{"dev", "test"}}}, map[string]interface{}{"env": "prod"}, true},
		{"notIn blocked", map[string]interface{}{"env": map[string]interface{}{"$notIn": []interface{}{"dev", "test"}}}, map[string]interface{}{"env": "dev"}, false},
		{"notIn empty set", map[string]interface{}{"env": map[string]interface{}{"$notIn": []interface{}{}}}, map[string]interface{}{"env": "prod"}, true},
		{"notIn missing key", map[string]interface{}{"env": map[string]interface{}{"$notIn": []interface{}{"dev"}}}, map[string]interface{}{}, false},
		{"notIn wrong type", map[string]interface{}{"env": map[string]interface{}{"$notIn": []interface{}{"dev"}}}, map[string]interface{}{"env": float64(42)}, true},

		// $gt / $lt / $gte / $lte (Rego orders null < bool < number < string < array < object)
		{"gt match", map[string]interface{}{"n": map[string]interface{}{"$gt": float64(10)}}, map[string]interface{}{"n": float64(10.5)}, true},
		{"gt equal", map[string]interface{}{"n": map[string]interface{}{"$gt": float64(10)}}, map[string]interface{}{"n": float64(10)}, false},
		{"gt less", map[string]interface{}{"n": map[string]interface{}{"$gt": float64(10)}}, map[string]interface{}{"n": float64(9)}, false},
		{"gt missing", map[string]interface{}{"n": map[string]interface{}{"$gt": float64(10)}}, map[string]interface{}{}, false},
		{"gt non-number string", map[string]interface{}{"n": map[string]interface{}{"$gt": float64(10)}}, map[string]interface{}{"n": "999"}, true},
		{"lt match", map[string]interface{}{"n": map[string]interface{}{"$lt": float64(10)}}, map[string]interface{}{"n": float64(-5)}, true},
		{"lt equal", map[string]interface{}{"n": map[string]interface{}{"$lt": float64(10)}}, map[string]interface{}{"n": float64(10)}, false},
		{"lt greater", map[string]interface{}{"n": map[string]interface{}{"$lt": float64(10)}}, map[string]interface{}{"n": float64(11)}, false},
		{"lt non-number string", map[string]interface{}{"n": map[string]interface{}{"$lt": float64(10)}}, map[string]interface{}{"n": "1"}, false},
		{"gte equal", map[string]interface{}{"n": map[string]interface{}{"$gte": float64(10)}}, map[string]interface{}{"n": float64(10)}, true},
		{"gte greater", map[string]interface{}{"n": map[string]interface{}{"$gte": float64(10)}}, map[string]interface{}{"n": float64(11)}, true},
		{"gte less", map[string]interface{}{"n": map[string]interface{}{"$gte": float64(10)}}, map[string]interface{}{"n": float64(9.9)}, false},
		{"lte equal", map[string]interface{}{"n": map[string]interface{}{"$lte": float64(10)}}, map[string]interface{}{"n": float64(10)}, true},
		{"lte less", map[string]interface{}{"n": map[string]interface{}{"$lte": float64(10)}}, map[string]interface{}{"n": float64(9.9)}, true},
		{"lte greater", map[string]interface{}{"n": map[string]interface{}{"$lte": float64(10)}}, map[string]interface{}{"n": float64(10.1)}, false},

		// Multiple operators on same key (AND)
		{"range inside", map[string]interface{}{"n": map[string]interface{}{"$gte": float64(1), "$lte": float64(10)}}, map[string]interface{}{"n": float64(5)}, true},
		{"range above", map[string]interface{}{"n": map[string]interface{}{"$gte": float64(1), "$lte": float64(10)}}, map[string]interface{}{"n": float64(11)}, false},
		{"range below", map[string]interface{}{"n": map[string]interface{}{"$gte": float64(1), "$lte": float64(10)}}, map[string]interface{}{"n": float64(0)}, false},
		{"combined str ops match", map[string]interface{}{"s": map[string]interface{}{"$startsWith": "prod-", "$notContains": "dryrun"}}, map[string]interface{}{"s": "prod-deploy"}, true},
		{"combined str ops fail", map[string]interface{}{"s": map[string]interface{}{"$startsWith": "prod-", "$notContains": "dryrun"}}, map[string]interface{}{"s": "prod-dryrun"}, false},

		// Multiple keys (AND)
		{"multi key both match", map[string]interface{}{"action": "delete", "env": "prod"}, map[string]interface{}{"action": "delete", "env": "prod"}, true},
		{"multi key one fails", map[string]interface{}{"action": "delete", "env": "prod"}, map[string]interface{}{"action": "delete", "env": "dev"}, false},
		{"multi key one missing", map[string]interface{}{"action": "delete", "env": "prod"}, map[string]interface{}{"action": "delete"}, false},

		// Ignored constraint shapes do not block on missing keys
		{"ignored non-string non-map", map[string]interface{}{"x": float64(42), "env": "prod"}, map[string]interface{}{"env": "prod"}, true},
		{"ignored unknown operator", map[string]interface{}{"x": map[string]interface{}{"$unknown": "y"}, "env": "prod"}, map[string]interface{}{"env": "prod"}, true},
		{"ignored wrong op type", map[string]interface{}{"x": map[string]interface{}{"$contains": float64(1)}, "env": "prod"}, map[string]interface{}{"env": "prod"}, true},
		{"empty arg constraints with command", map[string]interface{}{}, map[string]interface{}{"env": "prod"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := []PolicyRule{{
				ID:                  "probe",
				Effect:              "DENY",
				ToolPattern:         "*",
				Enabled:             boolPtr(true),
				ArgumentConstraints: tc.constraints,
			}}
			fbDenied := FallbackEvaluate(rules, "denylist", tc.toolArgs, "CustomTool") != ""
			if fbDenied != tc.wantDeny {
				t.Errorf("fallback denied=%v, want %v", fbDenied, tc.wantDeny)
			}
			// An empty argumentConstraints map leaves only a comment in Rego, which is not a valid rule body.
			if len(tc.constraints) == 0 {
				return
			}
			opaReason, decided := evaluateWithOPA(rules, "denylist", tc.toolArgs, "CustomTool", "")
			if !decided {
				t.Fatalf("OPA did not reach a decision")
			}
			opaDenied := opaReason != ""
			if opaDenied != fbDenied {
				t.Errorf("parity mismatch: OPA denied=%v (%q), fallback denied=%v", opaDenied, opaReason, fbDenied)
			}
		})
	}
}

func TestFallbackAndOPAParityMinimumTrustLevel(t *testing.T) {
	cases := []struct {
		name     string
		rule     PolicyRule
		toolArgs map[string]interface{}
		wantDeny bool
	}{
		{
			name:     "trust UNTRUSTED only",
			rule:     PolicyRule{ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true), MinimumTrustLevel: "UNTRUSTED"},
			toolArgs: map[string]interface{}{},
			wantDeny: true,
		},
		{
			name:     "trust VERIFIED only",
			rule:     PolicyRule{ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true), MinimumTrustLevel: "VERIFIED"},
			toolArgs: map[string]interface{}{},
			wantDeny: true,
		},
		{
			name:     "trust TRUSTED only",
			rule:     PolicyRule{ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true), MinimumTrustLevel: "TRUSTED"},
			toolArgs: map[string]interface{}{},
			wantDeny: true,
		},
		{
			name:     "trust unknown only",
			rule:     PolicyRule{ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true), MinimumTrustLevel: "UNKNOWN"},
			toolArgs: map[string]interface{}{},
			wantDeny: false,
		},
		{
			name: "default UNTRUSTED with non-matching command does not deny",
			rule: PolicyRule{
				ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true),
				MinimumTrustLevel:  "UNTRUSTED",
				CommandConstraints: &ListConstraints{Denied: []string{"rm *"}},
			},
			toolArgs: map[string]interface{}{"command": "ls -la"},
			wantDeny: false,
		},
		{
			name: "default UNTRUSTED with matching command denies",
			rule: PolicyRule{
				ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true),
				MinimumTrustLevel:  "UNTRUSTED",
				CommandConstraints: &ListConstraints{Denied: []string{"rm *"}},
			},
			toolArgs: map[string]interface{}{"command": "rm -rf /"},
			wantDeny: true,
		},
		{
			name: "unknown trust level blocks matching command rule from firing",
			rule: PolicyRule{
				ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true),
				MinimumTrustLevel:  "UNKNOWN",
				CommandConstraints: &ListConstraints{Denied: []string{"rm *"}},
			},
			toolArgs: map[string]interface{}{"command": "rm -rf /"},
			wantDeny: false,
		},
		{
			name: "trust TRUSTED with matching argument constraint denies",
			rule: PolicyRule{
				ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true),
				MinimumTrustLevel:   "TRUSTED",
				ArgumentConstraints: map[string]interface{}{"danger": "yes"},
			},
			toolArgs: map[string]interface{}{"danger": "yes"},
			wantDeny: true,
		},
		{
			name: "unknown trust level blocks matching argument constraint from firing",
			rule: PolicyRule{
				ID: "t", Effect: "DENY", ToolPattern: "*", Enabled: boolPtr(true),
				MinimumTrustLevel:   "UNKNOWN",
				ArgumentConstraints: map[string]interface{}{"danger": "yes"},
			},
			toolArgs: map[string]interface{}{"danger": "yes"},
			wantDeny: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := []PolicyRule{tc.rule}
			fbDenied := FallbackEvaluate(rules, "denylist", tc.toolArgs, "Bash") != ""
			if fbDenied != tc.wantDeny {
				t.Errorf("fallback denied=%v, want %v", fbDenied, tc.wantDeny)
			}
			// OPA rejects an unknown key lookup in the literal trust_levels map at
			// PrepareForEval time, so EvaluatePolicy actually falls back to
			// FallbackEvaluate for those rules.
			if _, known := trustLevels[tc.rule.MinimumTrustLevel]; tc.rule.MinimumTrustLevel != "" && !known {
				return
			}
			opaReason, decided := evaluateWithOPA(rules, "denylist", tc.toolArgs, "Bash", "")
			if !decided {
				t.Fatalf("OPA did not reach a decision")
			}
			opaDenied := opaReason != ""
			if opaDenied != fbDenied {
				t.Errorf("parity mismatch: OPA denied=%v (%q), fallback denied=%v", opaDenied, opaReason, fbDenied)
			}
		})
	}
}

func TestFallbackAndOPAParityWhitelistAllowRules(t *testing.T) {
	cases := []struct {
		name      string
		rule      PolicyRule
		toolName  string
		toolArgs  map[string]interface{}
		wantAllow bool
	}{
		{
			name: "allow by argumentConstraints match",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "CustomTool", Enabled: boolPtr(true),
				ArgumentConstraints: map[string]interface{}{"env": "dev"},
			},
			toolName:  "CustomTool",
			toolArgs:  map[string]interface{}{"env": "dev"},
			wantAllow: true,
		},
		{
			name: "allow by argumentConstraints mismatch",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "CustomTool", Enabled: boolPtr(true),
				ArgumentConstraints: map[string]interface{}{"env": "dev"},
			},
			toolName:  "CustomTool",
			toolArgs:  map[string]interface{}{"env": "prod"},
			wantAllow: false,
		},
		{
			name: "allow requires both command and argumentConstraints",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "Bash", Enabled: boolPtr(true),
				CommandConstraints:  &ListConstraints{Allowed: []string{"deploy*"}},
				ArgumentConstraints: map[string]interface{}{"env": "dev"},
			},
			toolName:  "Bash",
			toolArgs:  map[string]interface{}{"command": "deploy app", "env": "prod"},
			wantAllow: false,
		},
		{
			name: "allow matches both command and argumentConstraints",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "Bash", Enabled: boolPtr(true),
				CommandConstraints:  &ListConstraints{Allowed: []string{"deploy*"}},
				ArgumentConstraints: map[string]interface{}{"env": "dev"},
			},
			toolName:  "Bash",
			toolArgs:  map[string]interface{}{"command": "deploy app", "env": "dev"},
			wantAllow: true,
		},
		{
			name: "allow by minimumTrustLevel only",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "Read", Enabled: boolPtr(true),
				MinimumTrustLevel: "TRUSTED",
			},
			toolName:  "Read",
			toolArgs:  map[string]interface{}{},
			wantAllow: true,
		},
		{
			name: "allow rejected for unknown minimumTrustLevel",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "Read", Enabled: boolPtr(true),
				MinimumTrustLevel: "UNKNOWN",
			},
			toolName:  "Read",
			toolArgs:  map[string]interface{}{},
			wantAllow: false,
		},
		{
			name: "allow rejected when minimumTrustLevel unknown despite matching command",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "Bash", Enabled: boolPtr(true),
				MinimumTrustLevel:  "UNKNOWN",
				CommandConstraints: &ListConstraints{Allowed: []string{"ls*"}},
			},
			toolName:  "Bash",
			toolArgs:  map[string]interface{}{"command": "ls"},
			wantAllow: false,
		},
		{
			name: "allow respects toolPattern with argumentConstraints",
			rule: PolicyRule{
				ID: "a", Effect: "ALLOW", ToolPattern: "Read", Enabled: boolPtr(true),
				ArgumentConstraints: map[string]interface{}{"env": "dev"},
			},
			toolName:  "Bash",
			toolArgs:  map[string]interface{}{"env": "dev"},
			wantAllow: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rules := []PolicyRule{tc.rule}
			fbAllowed := FallbackEvaluate(rules, "whitelist", tc.toolArgs, tc.toolName) == ""
			if fbAllowed != tc.wantAllow {
				t.Errorf("fallback allowed=%v, want %v", fbAllowed, tc.wantAllow)
			}
			// See note in TestFallbackAndOPAParityMinimumTrustLevel: OPA fails to
			// compile unknown trust_levels keys and EvaluatePolicy falls back.
			if _, known := trustLevels[tc.rule.MinimumTrustLevel]; tc.rule.MinimumTrustLevel != "" && !known {
				return
			}
			opaReason, decided := evaluateWithOPA(rules, "whitelist", tc.toolArgs, tc.toolName, "")
			if !decided {
				t.Fatalf("OPA did not reach a decision")
			}
			opaAllowed := opaReason == ""
			if opaAllowed != fbAllowed {
				t.Errorf("parity mismatch: OPA allowed=%v (%q), fallback allowed=%v", opaAllowed, opaReason, fbAllowed)
			}
		})
	}
}
