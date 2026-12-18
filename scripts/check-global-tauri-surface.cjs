#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
//
// Gate for issue #145: if the renderer uses Tauri's global API, the XSS blast
// radius must be documented and must cover every registered command.
//
// This gate deliberately does NOT claim that `withGlobalTauri: false` makes XSS
// harmless. `window.__TAURI_INTERNALS__.invoke` remains reachable to any script
// that executes in the page origin. See docs/TAURI-GLOBAL-XSS-BLAST-RADIUS.md.
//
// Exit codes: 0 pass, 1 a check failed, 2 usage/IO, 3 self-test failed.

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const CONFIG = path.join(ROOT, 'src-tauri', 'tauri.conf.json');
const LIB = path.join(ROOT, 'src-tauri', 'src', 'lib.rs');
const CAPS = path.join(ROOT, 'src-tauri', 'capabilities', 'default.json');
const DOC = path.join(ROOT, 'docs', 'TAURI-GLOBAL-XSS-BLAST-RADIUS.md');

function extractCommands(lib) {
  const match = lib.match(/generate_handler!\[([\s\S]*?)\]/);
  if (!match) throw new Error('generate_handler! block not found');
  const body = match[1].replace(/\/\/.*$/gm, '');
  const commands = [];
  for (const part of body.split(',')) {
    const token = part.trim();
    if (!token) continue;
    if (!/^[A-Za-z_][A-Za-z0-9_:]*$/.test(token)) continue;
    commands.push(token);
  }
  return commands;
}

function permission(permissions, identifier) {
  return permissions.find((entry) => {
    if (typeof entry === 'string') return entry === identifier;
    return entry && entry.identifier === identifier;
  });
}

function scopedToAppData(entry) {
  if (!entry || typeof entry === 'string') return false;
  const allow = Array.isArray(entry.allow) ? entry.allow : [];
  return allow.some((rule) => rule && rule.path === '$APPDATA/**');
}

function check(input) {
  const errors = [];
  const conf = input.conf;
  const caps = input.caps;
  const doc = input.doc || '';
  const commands = extractCommands(input.lib);
  const global = conf && conf.app && conf.app.withGlobalTauri;

  if (global !== true && global !== false) {
    errors.push('app.withGlobalTauri must be explicitly true or false');
  }
  if (commands.length === 0) {
    errors.push('generate_handler! contains no commands');
  }

  if (global === true) {
    if (!input.doc) {
      errors.push('withGlobalTauri=true requires docs/TAURI-GLOBAL-XSS-BLAST-RADIUS.md');
    } else {
      const missing = [];
      for (const command of commands) {
        const basename = command.split('::').pop();
        // Word boundary, not substring: `sm2_encrypt` is a prefix of
        // `sm2_encrypt_full`, and a substring check would let the shorter
        // command disappear from the assessment unnoticed.
        const escaped = basename.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const exact = new RegExp(`(^|[^A-Za-z0-9_])${escaped}([^A-Za-z0-9_]|$)`);
        if (!exact.test(doc)) missing.push(basename);
      }
      if (missing.length) {
        errors.push(`assessment doc does not cover ${missing.length} command(s): ${missing.join(', ')}`);
      }
      if (!doc.includes('__TAURI_INTERNALS__')) {
        errors.push('assessment doc must name __TAURI_INTERNALS__ as the residual IPC path');
      }
      if (!doc.includes('script-src')) {
        errors.push('assessment doc must state the script-src mitigation');
      }
    }
  }

  const permissions = (caps && Array.isArray(caps.permissions)) ? caps.permissions : [];
  for (const id of ['fs:allow-read', 'fs:allow-write']) {
    if (!scopedToAppData(permission(permissions, id))) {
      errors.push(`${id} must be an object scoped to $APPDATA/**`);
    }
  }

  return { errors, commandCount: commands.length };
}

function selftest() {
  const lib = `fn run() { .invoke_handler(tauri::generate_handler![demo::foo, demo::bar]); }`;
  const caps = {
    permissions: [
      { identifier: 'fs:allow-read', allow: [{ path: '$APPDATA/**' }] },
      { identifier: 'fs:allow-write', allow: [{ path: '$APPDATA/**' }] },
    ],
  };
  const goodDoc = 'withGlobalTauri __TAURI_INTERNALS__ script-src foo bar clipboard-manager:allow-read-text';
  const cases = [
    ['complete doc passes', { conf: { app: { withGlobalTauri: true } }, caps, lib, doc: goodDoc }, false],
    ['missing command fails', { conf: { app: { withGlobalTauri: true } }, caps, lib, doc: goodDoc.replace(' bar', '') }, true],
    ['missing doc fails', { conf: { app: { withGlobalTauri: true } }, caps, lib, doc: '' }, true],
    ['global false needs no doc', { conf: { app: { withGlobalTauri: false } }, caps, lib, doc: '' }, false],
    ['missing internals note fails', { conf: { app: { withGlobalTauri: true } }, caps, lib, doc: goodDoc.replace('__TAURI_INTERNALS__', '') }, true],
    ['unscoped fs read fails', { conf: { app: { withGlobalTauri: true } }, caps: { permissions: [{ identifier: 'fs:allow-read', allow: [{ path: '$HOME/**' }] }] }, lib, doc: goodDoc }, true],
    ['prefix-only command is not coverage', { conf: { app: { withGlobalTauri: true } }, caps, lib, doc: goodDoc.replace('foo', 'foo_extra') }, true],
  ];
  let failed = 0;
  for (const [name, input, expectFail] of cases) {
    const bad = check(input).errors.length > 0;
    const ok = bad === expectFail;
    console.log(`${ok ? 'PASS' : 'FAIL'} selftest: ${name}`);
    if (!ok) failed++;
  }
  if (failed) {
    console.log(`SELFTEST FAILED: ${failed} case(s)`);
    process.exit(3);
  }
  console.log(`selftest ok: ${cases.length} cases`);
}

function read(file, label) {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch (err) {
    console.error(`FAIL: cannot read ${label} (${file}): ${err.message}`);
    process.exit(2);
  }
}

function main() {
  if (process.argv.includes('--self-test')) return selftest();

  let conf;
  try {
    conf = JSON.parse(read(CONFIG, 'tauri.conf.json'));
  } catch (err) {
    console.error(`FAIL: cannot parse tauri.conf.json: ${err.message}`);
    process.exit(2);
  }
  const caps = JSON.parse(read(CAPS, 'capabilities/default.json'));
  const lib = read(LIB, 'src-tauri/src/lib.rs');
  const docPath = fs.existsSync(DOC) ? DOC : null;
  const doc = docPath ? read(docPath, 'assessment doc') : '';

  const result = check({ conf, caps, lib, doc });
  console.log(`registered commands: ${result.commandCount}`);
  if (result.errors.length) {
    for (const error of result.errors) console.log(`FAIL ${error}`);
    process.exit(1);
  }
  console.log('PASS withGlobalTauri is explicit');
  console.log(`PASS assessment covers ${result.commandCount}/${result.commandCount} registered commands`);
  console.log('PASS fs read/write are scoped to $APPDATA/**');
  console.log('PASS global Tauri surface is documented');
}

main();
