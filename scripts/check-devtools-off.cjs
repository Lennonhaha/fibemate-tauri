#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Fail when the shipped window configuration leaves the WebView devtools open.
//
// Tauri enables devtools in debug builds regardless of this flag; the flag
// matters for release builds. `devtools: true` in the tracked config means the
// installed desktop app ships a console that can read localStorage (where the
// session token lives) and call every command exposed to the frontend.
//
// Usage: node scripts/check-devtools-off.cjs [--selftest]

const fs = require('fs');
const path = require('path');

const CONFIG = path.join(__dirname, '..', 'src-tauri', 'tauri.conf.json');

function offenders(conf) {
  const windows = (conf && conf.app && conf.app.windows) || [];
  return windows
    .map((w, i) => ({ i, devtools: w && w.devtools }))
    .filter((w) => w.devtools === true)
    .map((w) => 'app.windows[' + w.i + '].devtools = true');
}

function selftest() {
  const cases = [
    { name: 'devtools true is rejected', conf: { app: { windows: [{ devtools: true }] } }, expectFail: true },
    { name: 'devtools false is accepted', conf: { app: { windows: [{ devtools: false }] } }, expectFail: false },
    { name: 'devtools absent is accepted', conf: { app: { windows: [{}] } }, expectFail: false },
  ];
  let failed = 0;
  for (const c of cases) {
    const bad = offenders(c.conf).length > 0;
    const ok = bad === c.expectFail;
    console.log((ok ? 'PASS' : 'FAIL') + ' selftest: ' + c.name);
    if (!ok) failed++;
  }
  if (failed) {
    console.log('SELFTEST FAILED: ' + failed + ' case(s)');
    process.exit(1);
  }
  console.log('selftest ok: 3 cases');
}

function main() {
  if (process.argv.includes('--selftest')) return selftest();
  let conf;
  try {
    conf = JSON.parse(fs.readFileSync(CONFIG, 'utf8'));
  } catch (e) {
    console.error('FAIL: cannot parse ' + CONFIG + ': ' + e.message);
    process.exit(2);
  }
  const bad = offenders(conf);
  if (bad.length) {
    console.error('FAIL: release window leaves devtools reachable: ' + bad.join(', '));
    console.error('Set devtools to false (or drop the key) in ' + CONFIG);
    process.exit(1);
  }
  console.log('ok: no window sets devtools = true');
}

main();
