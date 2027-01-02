#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the SolonGate contributors

# Checks gofmt, go vet and go test across every Go module in this repository,
# then runs the node:test suite for packages/hooks/opencode-plugin.mjs.
set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
cd "$REPO"

for m in guard policy shared sandbox core cli tui app crypto; do
  echo "== packages/$m =="
  (
    cd "packages/$m"
    # gofmt -l exits 0 even when it lists files; fail explicitly on drift (#282).
    unformatted=$(gofmt -l .)
    if [ -n "$unformatted" ]; then
      echo "gofmt needed on:" >&2
      echo "$unformatted" >&2
      exit 1
    fi
    go vet ./...
    go test -count=1 ./...
  )
done

echo "== packages/hooks =="
node --test packages/hooks/opencode-plugin.test.mjs packages/hooks/scripts/build-platforms.test.mjs
