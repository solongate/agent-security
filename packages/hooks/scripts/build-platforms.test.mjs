// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 the SolonGate contributors

// Tests for build-platforms.sh's Go lookup. The no-toolchain case is the one
// that matters: it must name the paths it searched, not just the final `go`
// PATH fallback.
//
// Two things would otherwise make that case untestable, and the test works
// around both rather than skipping:
//  - The script checks hardcoded locations (/usr/local/go/bin/go and friends).
//    On Linux the test runs the script in a private mount namespace (unshare
//    -rm) with an empty tmpfs over each directory that holds one, so those
//    checks see nothing. Elsewhere, if one of them exists, the test skips.
//  - The script falls back to `go` on PATH. The test gives it a PATH holding
//    only the utilities the script needs, so a system-wide go cannot be found.
//
// Run with: node --test packages/hooks/scripts/build-platforms.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  accessSync,
  constants,
  mkdtempSync,
  rmSync,
  symlinkSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, 'build-platforms.sh');

const hardcoded = [
  '/usr/local/go/bin/go',
  '/usr/lib/go/bin/go',
  '/opt/homebrew/bin/go',
  '/usr/local/bin/go',
];

// Utilities the script runs before it reaches the Go check. Nothing else.
const tools = ['cat', 'dirname', 'find', 'sort'];

function executable(p) {
  try {
    accessSync(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findTool(name) {
  return ['/usr/bin', '/bin']
    .map((d) => join(d, name))
    .find((p) => executable(p));
}

// Directories holding a hardcoded Go that would otherwise be found.
const masks = [...new Set(hardcoded.filter(executable).map(dirname))];

// Probe once whether a mount namespace can be made here.
const unshare = findTool('unshare');
const canIsolate =
  process.platform === 'linux' &&
  unshare !== undefined &&
  spawnSync(unshare, ['-rm', '/bin/true'], { encoding: 'utf8' }).status === 0;

// A PATH with symlinks to the needed utilities and no go.
function toolDir() {
  const dir = mkdtempSync(join(tmpdir(), 'build-platforms-bin-'));
  for (const name of tools) {
    symlinkSync(findTool(name), join(dir, name));
  }
  return dir;
}

test('missing Go error names every path it searched', (t) => {
  if (process.platform === 'win32') {
    return t.skip('POSIX shell script');
  }
  if (masks.length > 0 && !canIsolate) {
    return t.skip(
      'a Go toolchain is installed at a searched path and no mount namespace is available to hide it',
    );
  }

  const home = mkdtempSync(join(tmpdir(), 'build-platforms-home-'));
  const bin = toolDir();
  try {
    const env = { PATH: bin, HOME: home, SG_SCRIPT: script, SG_MOUNT: findTool('mount') };
    // Inside the namespace, blank out each directory holding a hardcoded go,
    // then run the script. Exit 99 means a mask failed; the script never does.
    // The inner shell runs with the restricted PATH, so mount is named by path.
    const inner =
      'for d in "$@"; do "$SG_MOUNT" -t tmpfs none "$d" || exit 99; done; ' +
      'exec /bin/sh "$SG_SCRIPT" linux-x64';
    const r = masks.length
      ? spawnSync(unshare, ['-rm', '/bin/sh', '-c', inner, 'sh', ...masks], {
          env,
          encoding: 'utf8',
        })
      : spawnSync('/bin/sh', [script, 'linux-x64'], { env, encoding: 'utf8' });

    if (r.status === 99) {
      return t.skip('could not mask hardcoded Go locations');
    }
    assert.notEqual(r.status, 0, `expected failure without Go; stderr: ${r.stderr}`);
    const expected = [join(home, 'go/bin/go'), ...hardcoded];
    for (const p of expected) {
      assert.ok(
        r.stderr.includes(p),
        `error does not name searched path ${p}; stderr: ${r.stderr}`,
      );
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
    rmSync(bin, { recursive: true, force: true });
  }
});
