// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package guardcore

import (
	"bytes"
	"encoding/json"
	"hash/fnv"
	"strconv"

	"github.com/solongate/agent-security/packages/policy"
)

func RawFields(b json.RawMessage) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	if len(b) == 0 {
		return m
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return map[string]json.RawMessage{}
	}
	return m
}

// firstTruthy returns the raw and decoded value of the first key whose value
// is valid JSON and truthy in JavaScript terms.
func firstTruthy(f map[string]json.RawMessage, keys []string) (json.RawMessage, interface{}, bool) {
	for _, k := range keys {
		v, ok := f[k]
		if !ok || len(v) == 0 {
			continue
		}
		var probe interface{}
		if json.Unmarshal(v, &probe) != nil {
			continue
		}
		if policy.JSTruthy(probe) {
			return v, probe, true
		}
	}
	return nil, nil, false
}

func JsOrRaw(f map[string]json.RawMessage, keys ...string) json.RawMessage {
	v, _, _ := firstTruthy(f, keys)
	return v
}

func JsOrString(f map[string]json.RawMessage, keys ...string) string {
	_, probe, ok := firstTruthy(f, keys)
	if !ok {
		return ""
	}
	return policy.JSToString(probe)
}

func CompactJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return string(raw)
	}
	return buf.String()
}

func CallFingerprint(s string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(s))
	return strconv.FormatUint(uint64(h.Sum32()), 16)
}

func ArgsFingerprint(args map[string]interface{}) string {
	if args == nil {
		args = map[string]interface{}{}
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	return CallFingerprint(CompactJSON(raw))
}
