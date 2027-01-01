# Contributing to SolonGate

Thanks for being here. Read this once before your first pull request please.

Go 1.26. There is one implementation of the guard, in Go. The one JavaScript
file in the tree, `packages/hooks/opencode-plugin.mjs`, is a thin protocol
shim with no policy logic of its own: it spawns the Go binary and translates
OpenCode's plugin API to SolonGate's hook protocol, nothing more.

## Setting up

```bash
git clone https://github.com/solongate/agent-security.git
cd agent-security
./scripts/install.sh
solongate
```

### Working on the OpenCode plugin

`packages/hooks/opencode-plugin.mjs` needs Node 20 or later and nothing else:
there is no `package.json` and no dependencies to install. Its test suite is
the `node:test` file next to it and can be run on its own:

```bash
node --test packages/hooks/opencode-plugin.test.mjs
```

The tests run on POSIX hosts (Linux, macOS); on Windows they are skipped
because the fake guard they spawn is a POSIX shell script.

To exercise the plugin by hand against a real guard binary, install first
(`./scripts/install.sh` puts `solongate-guard` at
`~/.solongate/bin/solongate-guard`, which is where the plugin looks when no
baked path is present), then load `packages/hooks/opencode-plugin.mjs` as an
OpenCode plugin and try a tool call. The plugin only talks to the guard's
`opencode`, `audit` and `tokens` subcommands, so changes to it should be
checked with both the node test suite and a real OpenCode session.

### What lives where

| Package | What it is |
| --- | --- |
| `packages/guard` | The guard. Runs on every tool call and decides. |
| `packages/policy` | The policy engine: JSON rules compiled to Rego, evaluated in process. |
| `packages/shared` | Shapes more than one program has to agree about. No dependencies, on purpose. |
| `packages/sandbox` | The kernel confinement: Landlock, Seatbelt, a Windows deny, and the closed box. |
| `packages/core` | What both surfaces stand on: config, the local store, install state, health. |
| `packages/cli` | The subcommands. Prints and exits. |
| `packages/tui` | The TUI. Full screen, stays open. |
| `packages/app` | The binary: dispatch, the human-only gate, and `--help`. |
| `packages/hooks` | The hook programs, and the scripts that build what ships. |

## Checking your change

```bash
./scripts/sg-unit-check.sh
```

That runs the unit tests for `shared`, `sandbox`, `guard`, `policy` and `core`,
plus the `node:test` suite for the OpenCode plugin
(`packages/hooks/opencode-plugin.test.mjs`, needs Node 20 or later, no
dependencies).
`cli`, `tui` and `app` have none. They just print to the screen and run
commands, so there's nothing to unit-test in them.

Four end-to-end scripts too.

For Linux:

```bash
./scripts/sg-parity-check.sh      # the guard decides every case the way it's supposed to
./scripts/sg-layers-check.sh      # every layer (DLP, rate limit, tamper, etc.) must block what it says it blocks
./scripts/sg-box-check.sh         # the sandbox must actually lock the agent in, needs bwrap
```

For macOS:

```bash
./scripts/sg-parity-check.sh      # the guard decides every case the way it's supposed to
./scripts/sg-layers-check.sh      # every layer (DLP, rate limit, tamper, etc.) must block what it says it blocks
./scripts/sg-seatbelt-check.sh    # same check, for macOS's Seatbelt
```

For Windows, none of these run. Only the unit tests above do.

Two things check the decision path, and neither is a test suite. Ten
end-to-end cases drive the real guard binary through protected paths,
require-sandbox, agent scoping, and the `.last-deny` flag, asserting the exit
code the guard must produce; twenty-eight more drive it through every layer
that refuses something. That means DLP in all four modes and on file content,
the rate limit, tamper protection, the four policy constraint kinds, whitelist
mode. Alongside them, Go's own unit tests cover the decisions a pure function
can answer.

These scripts don't cover everything, so also try your change by hand against
a real agent, and say in the pull request which client you used and whether
the result matched what you expected.

When you add major new functionality to `shared`, `sandbox`, `guard`, `policy`,
or `core`, add tests for it to that package's suite in the same pull request.

## Code style

- **Go code**: run `gofmt` and make sure `go vet` is clean. No other linter.
- **`packages/hooks/opencode-plugin.mjs`**: the one JavaScript file in the
  tree. It's a thin protocol shim with no policy logic of its own, spawning
  the Go binary for every event; keep it that way.
- **Comment the "why", not the "what"**: say what a piece of code is
  protecting against, not what it does. If you delete a check, explain in the
  pull request why it's safe to remove.
- **Don't add new dependencies to the guard's decision path** (the code that
  runs before every tool call) without explaining why in the pull request.

## Commit messages

Say what you did and why, in plain English. Keep the first sentence as a short
summary, and add more detail below it if the change needs context.

Every commit needs a `Signed-off-by` trailer (`git commit -s`), asserting you
have the right to submit the change under this project's license. CI checks
for it on every commit in a pull request and rejects any that are missing it.

## Dependencies

Go modules (`go.sum` per package) are the only way a dependency enters this
repository; nothing is vendored by hand.
[Dependabot](dependabot.yaml) opens a weekly pull request per
ecosystem/module, grouped so a bump arrives as one review rather than several
duplicates. There is no conformance suite backing these any more (see
`ci.yaml`), so a bump is reviewed by hand, not merged on a green tick alone.

A dependency on the guard's decision path (`packages/guard`, `packages/policy`,
`packages/shared`) is a liability rather than a convenience, which is why
`shared` has none and why adding one anywhere on that path needs to be
explained in the pull request, per the code style section above.

## Pull requests

Keep one concern per pull request, so a fix can be reverted without taking a
refactor with it. Say exactly what you tested, since there's no test suite to
back that up. CI has to be fully green. And if the change affects what an
existing policy means, say so in the title, since somebody's live setup will
behave differently.

Every pull request is reviewed by a maintainer listed in
[CODEOWNERS](CODEOWNERS) before it merges. A review checks: CI is
fully green, the change follows the code style and dependency rules above,
a change to the decision path (`packages/guard`, `packages/policy`,
`packages/shared`, `packages/hooks`) carries the justification that section
asks for, and a behavior change updates the docs in the same pull request
(see below). A pull request that fails any of these is not merged.

If a change makes README.md or SECURITY.md say something that's no longer
true, update it in the same pull request. A pull request that leaves the
docs wrong is not done.

## Security issues

Found a security bypass? Report it privately per [SECURITY.md](SECURITY.md),
not as a public issue or pull request. Once it's fixed, the fix itself ships
as a normal pull request.

## Licensing of contributions

This project is under the **Apache License 2.0**. By submitting a contribution,
you agree it's licensed under the same terms, you keep the copyright, there's
no CLA to sign, and nobody needs to assign anything.

Apache 2.0 also grants a patent licence on your contribution to everyone who
uses the project, and revokes that licence for anyone who sues the project
over a patent claim.

## Maintainers

[CODEOWNERS](CODEOWNERS) lists who reviews what; currently that's
@codeyevsky and @qarademir for the whole repository, called out separately
for the decision path (`packages/guard`, `packages/policy`, `packages/shared`,
`packages/hooks`) and for release/CI machinery (`.github/workflows`,
`install.sh`), since a change there is never reviewed as an ordinary one.

The maintainers review and merge pull requests, triage security reports
per [SECURITY.md](SECURITY.md), and cut releases. Release artifacts are
signed through Sigstore with a short-lived OIDC identity minted per run (see
`release.yaml`), so there is no long-lived signing key for a maintainer to
hold or to lose.