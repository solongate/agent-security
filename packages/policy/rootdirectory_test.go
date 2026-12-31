// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

package policy

import (
	"encoding/json"
	"testing"

	"github.com/solongate/agent-security/packages/shared"
)

// A rootDirectory is a directory, so a sibling whose name merely starts with
// the same characters ("project-other" vs "project") must not count as inside it.
func TestRootDirectoryRejectsSiblingWithSharedPrefix(t *testing.T) {
	pol := &shared.Policy{
		Mode: "denylist",
		Rules: json.RawMessage(`[
			{"id":"confine","effect":"DENY","toolPattern":"*","enabled":true,
			 "pathConstraints":{"rootDirectory":"/home/user/project"}}
		]`),
	}
	got := EvaluatePolicy(pol, args("file_path", "/home/user/project-other/secret"), "Read", "/home/user/project")
	if got == "" {
		t.Fatal("expected sibling directory /home/user/project-other to be denied as outside rootDirectory /home/user/project, got allow")
	}
}

// A path that starts with the root but climbs out of it with ".." resolves outside
// the root, so it must be denied even though its raw text begins with the root.
func TestRootDirectoryRejectsDotDotEscape(t *testing.T) {
	pol := &shared.Policy{
		Mode: "denylist",
		Rules: json.RawMessage(`[
			{"id":"confine","effect":"DENY","toolPattern":"*","enabled":true,
			 "pathConstraints":{"rootDirectory":"/home/user/project"}}
		]`),
	}
	got := EvaluatePolicy(pol, args("file_path", "/home/user/project/../../etc/passwd"), "Read", "/home/user/project")
	if got == "" {
		t.Fatal("expected /home/user/project/../../etc/passwd to be denied as outside rootDirectory /home/user/project, got allow")
	}
}

func TestRootDirectoryAllowsPathInsideRoot(t *testing.T) {
	pol := &shared.Policy{
		Mode: "denylist",
		Rules: json.RawMessage(`[
			{"id":"confine","effect":"DENY","toolPattern":"*","enabled":true,
			 "pathConstraints":{"rootDirectory":"/home/user/project"}}
		]`),
	}
	if got := EvaluatePolicy(pol, args("file_path", "/home/user/project/src/main.go"), "Read", "/home/user/project"); got != "" {
		t.Fatalf("expected a path inside rootDirectory to be allowed, got %q", got)
	}
}
