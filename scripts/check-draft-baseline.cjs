#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 FIBEMATE Contributors
//
// Refuse to promote a draft whose build predates main (#118).
//
// A draft release is a snapshot: `targetCommitish` is the commit it was built from.
// main keeps moving, so a draft that was correct when it was created becomes stale
// without anything turning red -- the artifacts still verify, because they verify
// against the commit they were built from. Promoting it publishes code that does not
// contain the fixes main has since received.
//
// This gate compares the draft's target with the current main head. Not "is the
// target an ancestor of main" -- a stale draft is always an ancestor. Equality is
// the only condition under which the artifact set matches the reviewed tree.
//
// Usage:
//   node scripts/check-draft-baseline.cjs --tag v3.3.16
//   node scripts/check-draft-baseline.cjs --release-id 458946642
//   node scripts/check-draft-baseline.cjs --tag v3.3.16 --main-sha <sha>   # test override
//   node scripts/check-draft-baseline.cjs --self-test
//
// For tests, CHECK_DRAFT_BASELINE_FIXTURE=<json> replaces `gh` I/O with a fixture
// table (endpoint -> {status, body}); --self-test uses it to exercise the real CLI
// exit codes without touching the network.
//
// Exit codes: 0 aligned, 1 gate failure (named), 2 usage or API error.
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync, spawnSync } = require('child_process');

const EXIT_OK = 0;
const EXIT_GATE = 1;
const EXIT_USAGE = 2;

const CODES = {
  OK: 'ALIGNED',
  NO_TARGET: 'NO_TARGET',
  NOT_DRAFT: 'NOT_DRAFT',
  TARGET_UNRESOLVED: 'TARGET_UNRESOLVED',
  STALE: 'STALE_DRAFT',
  MAIN_UNRESOLVED: 'MAIN_UNRESOLVED',
  TAG_MISMATCH: 'TAG_MISMATCH',
  RELEASE_NOT_FOUND: 'RELEASE_NOT_FOUND',
};

class GateError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'GateError';
    this.code = code;
    this.exitCode = EXIT_GATE;
  }
}

function isSha(s) {
  return typeof s === 'string' && /^[0-9a-f]{7,40}$/i.test(s);
}

function shasMatch(a, b) {
  const x = String(a || '').toLowerCase();
  const y = String(b || '').toLowerCase();
  if (!x || !y) return false;
  if (!isSha(x) || !isSha(y)) return false;
  const n = Math.min(x.length, y.length);
  return x.slice(0, n) === y.slice(0, n);
}

/**
 * Pure decision function. All I/O happens before this is called.
 *
 * @param {object} input
 * @param {boolean} input.isDraft
 * @param {string|null} input.target        targetCommitish from the release
 * @param {string} input.mainSha            current head of main
 * @param {string|null} [input.resolvedTargetSha] target resolved to a sha (branch names)
 * @returns {{ok: boolean, code: string, detail: string}}
 */
function classify(input) {
  const { isDraft, target, mainSha, resolvedTargetSha } = input;
  if (isDraft !== true) {
    return { ok: false, code: CODES.NOT_DRAFT, detail: 'release is not a draft' };
  }
  if (!target || typeof target !== 'string') {
    return { ok: false, code: CODES.NO_TARGET, detail: 'release has no targetCommitish' };
  }
  if (!mainSha) {
    return { ok: false, code: CODES.MAIN_UNRESOLVED, detail: 'main head could not be resolved' };
  }

  const targetSha = isSha(target) ? target : resolvedTargetSha;
  if (!targetSha) {
    return {
      ok: false,
      code: CODES.TARGET_UNRESOLVED,
      detail: `targetCommitish=${target} is not a sha and did not resolve`,
    };
  }
  if (shasMatch(targetSha, mainSha)) {
    return { ok: true, code: CODES.OK, detail: `target=${target} main=${mainSha}` };
  }
  return {
    ok: false,
    code: CODES.STALE,
    detail: `target=${target} (${String(targetSha).slice(0, 12)}) main=${mainSha}. ` +
      'Rebuild the draft from the current main before promoting.',
  };
}

const FIXTURE_ENV = 'CHECK_DRAFT_BASELINE_FIXTURE';

/**
 * Test-only I/O shim: the fixture maps an endpoint (args[1]) to {status, body}.
 * It exists so the self-test can drive the real CLI without network or credentials.
 */
function ghFromFixture(file, args) {
  const table = JSON.parse(fs.readFileSync(file, 'utf8'));
  const endpoint = args[1];
  const entry = table[endpoint];
  if (!entry) throw new Error(`fixture has no entry for ${endpoint}`);
  if (entry.status !== 200) throw new Error(`gh: HTTP ${entry.status} (fixture)`);
  return typeof entry.body === 'string' ? entry.body : JSON.stringify(entry.body);
}

function gh(args) {
  const fixturePath = process.env[FIXTURE_ENV];
  if (fixturePath) return ghFromFixture(fixturePath, args);
  return execFileSync('gh', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function resolveMain(repo, override) {
  if (override) return override;
  return gh(['api', `repos/${repo}/commits/main`, '--jq', '.sha']);
}

function resolveRef(repo, ref) {
  try {
    return gh(['api', `repos/${repo}/commits/${encodeURIComponent(ref)}`, '--jq', '.sha']);
  } catch (e) {
    return null;
  }
}

function readRelease(repo, { tag, releaseId }, ghFn = gh) {
  const endpoint = releaseId
    ? `repos/${repo}/releases/${releaseId}`
    : `repos/${repo}/releases/tags/${encodeURIComponent(tag)}`;
  let j;
  try {
    j = JSON.parse(ghFn(['api', endpoint]));
  } catch (e) {
    // A draft created without a tag carries tag_name "untagged-...". The operator still
    // types the version they meant, so the draft is findable by name — but a name is a
    // label, not a coordinate. Never promote on a name match. Look up the draft only to
    // explain why the requested tag was not found.
    if (releaseId || !tag) throw e;
    let list;
    try {
      list = JSON.parse(ghFn(['api', `repos/${repo}/releases?per_page=100`]));
    } catch (listError) {
      throw e; // the tag lookup failure is the relevant one
    }
    const drafts = Array.isArray(list) ? list.filter((r) => r && r.draft === true) : [];
    // Accept only the tag coordinate itself. This also covers the case where the draft
    // exists with the right tag but the tags endpoint does not return it.
    const byTag = drafts.filter((r) => String(r.tag_name || '') === tag);
    if (byTag.length === 1) {
      j = byTag[0];
    } else {
      // Exact name equality only: no substring matching. A draft called v3.3.2 must
      // never satisfy a request for v3.3.20.
      const byName = drafts.filter((r) => String(r.name || '').trim() === tag);
      if (byName.length > 0) {
        const seen = byName
          .map((r) => `id=${r.id} tag_name=${r.tag_name} name=${JSON.stringify(r.name)}`)
          .join(' | ');
        throw new GateError(
          CODES.TAG_MISMATCH,
          `draft tag does not match the requested tag; refusing to promote (requested=${tag}; ${seen})`
        );
      }
      throw new GateError(
        CODES.RELEASE_NOT_FOUND,
        `no release or draft matches tag ${tag} (tag_name lookup failed; ${drafts.length} draft(s) listed)`
      );
    }
  }
  return { isDraft: j.draft === true, target: j.target_commitish || null, name: j.tag_name || j.name, tagName: j.tag_name || '', releaseId: j.id };
}

function selfTest() {
  const MAIN = 'bb7c788054040d662fd2335d4032e0e61e0f4943';
  const OLD = 'ec4546f110b457c8edcdb6c83a6c6c087cbacbb0';
  const cases = [
    { name: 'aligned sha passes', input: { isDraft: true, target: MAIN, mainSha: MAIN }, want: CODES.OK },
    { name: 'stale sha fails (ancestor of main)', input: { isDraft: true, target: OLD, mainSha: MAIN }, want: CODES.STALE },
    { name: 'short sha prefix of main passes', input: { isDraft: true, target: 'bb7c788', mainSha: MAIN }, want: CODES.OK },
    { name: 'branch main resolving to main passes', input: { isDraft: true, target: 'main', mainSha: MAIN, resolvedTargetSha: MAIN }, want: CODES.OK },
    { name: 'branch main resolving elsewhere fails', input: { isDraft: true, target: 'main', mainSha: MAIN, resolvedTargetSha: OLD }, want: CODES.STALE },
    { name: 'unresolvable branch fails', input: { isDraft: true, target: 'release/3.3', mainSha: MAIN }, want: CODES.TARGET_UNRESOLVED },
    { name: 'missing target fails', input: { isDraft: true, target: null, mainSha: MAIN }, want: CODES.NO_TARGET },
    { name: 'non-draft fails', input: { isDraft: false, target: MAIN, mainSha: MAIN }, want: CODES.NOT_DRAFT },
  ];
  let fails = 0;
  let total = 0;
  for (const c of cases) {
    total += 1;
    const got = classify(c.input);
    const ok = got.ok === (c.want === CODES.OK) && got.code === c.want;
    if (!ok) fails += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${c.name} -> ${got.code}${got.ok ? '' : ' :: ' + got.detail}`);
  }

  // ── readRelease: a draft is matched by tag coordinate, never by name ──────────
  const REPO = 'Lennonhaha/fibemate-tauri';
  const tagEndpoint = `repos/${REPO}/releases/tags/v3.3.20`;
  const listEndpoint = `repos/${REPO}/releases?per_page=100`;
  const untaggedDraft = {
    id: 458946642,
    draft: true,
    tag_name: 'untagged-3f2a9c',
    name: 'v3.3.20',
    target_commitish: MAIN,
  };
  const stub = (routes) => (args) => {
    const entry = routes[args[1]];
    if (!entry) throw new Error(`unexpected gh call: ${args[1]}`);
    if (entry.status !== 200) throw new Error(`gh: HTTP ${entry.status}`);
    return typeof entry.body === 'string' ? entry.body : JSON.stringify(entry.body);
  };

  const readCases = [
    {
      name: 'name matches but tag_name is untagged -> TAG_MISMATCH',
      routes: { [tagEndpoint]: { status: 404 }, [listEndpoint]: { status: 200, body: [untaggedDraft] } },
      want: CODES.TAG_MISMATCH,
    },
    {
      name: 'another version is not a name match -> RELEASE_NOT_FOUND',
      routes: {
        [tagEndpoint]: { status: 404 },
        [listEndpoint]: { status: 200, body: [{ ...untaggedDraft, name: 'v3.3.2' }] },
      },
      want: CODES.RELEASE_NOT_FOUND,
    },
    {
      name: 'draft carrying the requested tag is accepted',
      routes: {
        [tagEndpoint]: { status: 404 },
        [listEndpoint]: { status: 200, body: [{ ...untaggedDraft, tag_name: 'v3.3.20' }] },
      },
      want: CODES.OK,
    },
  ];
  for (const c of readCases) {
    total += 1;
    let got = 'THREW';
    let detail = '';
    try {
      const r = readRelease(REPO, { tag: 'v3.3.20' }, stub(c.routes));
      got = r.tagName === 'v3.3.20' ? CODES.OK : 'WRONG_TAG';
      detail = `tagName=${r.tagName}`;
    } catch (e) {
      got = (e && e.code) || 'THREW';
      detail = e && e.message ? e.message : String(e);
    }
    const ok = got === c.want;
    if (!ok) fails += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${c.name} -> ${got}${ok ? '' : ' :: ' + detail}`);
  }

  // ── CLI contract: exit code and message, end to end ──────────────────────────
  const cliCases = [
    {
      name: 'CLI refuses an untagged draft (exit 1 + promote message)',
      fixture: { [tagEndpoint]: { status: 404 }, [listEndpoint]: { status: 200, body: [untaggedDraft] } },
      wantStatus: EXIT_GATE,
      wantText: 'draft tag does not match the requested tag; refusing to promote',
    },
    {
      name: 'CLI accepts an aligned draft (exit 0)',
      fixture: {
        [tagEndpoint]: { status: 200, body: { ...untaggedDraft, tag_name: 'v3.3.20' } },
        [listEndpoint]: { status: 200, body: [] },
      },
      wantStatus: EXIT_OK,
      wantText: CODES.OK,
    },
  ];
  for (const c of cliCases) {
    total += 1;
    const res = runCliWithFixture(c.fixture, ['--tag', 'v3.3.20', '--repo', REPO, '--main-sha', MAIN]);
    const ok = res.status === c.wantStatus && res.out.includes(c.wantText);
    if (!ok) fails += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${c.name} -> exit ${res.status}`);
    if (!ok) console.log(`  output: ${res.out.trim() || '(empty)'}`);
  }

  console.log(fails === 0
    ? `SELF-TEST OK (${total}/${total})`
    : `SELF-TEST FAILED (${fails}/${total})`);
  process.exit(fails === 0 ? EXIT_OK : EXIT_GATE);
}

function runCliWithFixture(fixture, args) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'check-draft-baseline-'));
  const file = path.join(dir, 'fixture.json');
  fs.writeFileSync(file, JSON.stringify(fixture), 'utf8');
  try {
    const env = { ...process.env, [FIXTURE_ENV]: file, GITHUB_OUTPUT: '' };
    const res = spawnSync(process.execPath, [__filename, ...args], { encoding: 'utf8', env });
    return { status: res.status, out: `${res.stdout || ''}${res.stderr || ''}` };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function parseArgs(argv) {
  const out = { repo: process.env.GITHUB_REPOSITORY || 'Lennonhaha/fibemate-tauri' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--self-test') out.selfTest = true;
    else if (a === '--tag') out.tag = argv[++i];
    else if (a === '--release-id') out.releaseId = argv[++i];
    else if (a === '--main-sha') out.mainSha = argv[++i];
    else if (a === '--repo') out.repo = argv[++i];
    else if (a === '--json') out.json = true;
    else if (a === '--help' || a === '-h') out.help = true;
    else { console.error(`unknown argument: ${a}`); out.bad = true; }
  }
  return out;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    console.log('usage: check-draft-baseline.cjs (--tag <tag> | --release-id <id>) [--main-sha <sha>] [--repo o/r] [--json] | --self-test');
    process.exit(EXIT_OK);
  }
  if (args.selfTest) return selfTest();
  if (args.bad || (!args.tag && !args.releaseId)) {
    console.error('usage: --tag <tag> or --release-id <id> required (or --self-test)');
    process.exit(EXIT_USAGE);
  }

  let release;
  let mainSha;
  try {
    release = readRelease(args.repo, args);
    mainSha = resolveMain(args.repo, args.mainSha);
  } catch (e) {
    if (e && e.exitCode === EXIT_GATE) {
      console.error(`${e.code}: ${e.message}`);
      process.exit(EXIT_GATE);
    }
    console.error(`API ERROR: ${e.message}`);
    process.exit(EXIT_USAGE);
  }

  const resolvedTargetSha = isSha(release.target) ? null : resolveRef(args.repo, release.target);
  const verdict = classify({
    isDraft: release.isDraft,
    target: release.target,
    mainSha,
    resolvedTargetSha,
  });

  if (args.json) {
    console.log(JSON.stringify({ ...verdict, release: release.name, target: release.target, main: mainSha }));
  } else {
    console.log(`${verdict.code} ${verdict.detail}`);
  }
  // Let the workflow publish the tag that actually exists, not the label the operator typed.
  if (process.env.GITHUB_OUTPUT && release.tagName) {
    require('fs').appendFileSync(
      process.env.GITHUB_OUTPUT,
      `tag=${release.tagName}\nrelease_id=${release.releaseId}\n`,
      'utf8'
    );
  }
  process.exit(verdict.ok ? EXIT_OK : EXIT_GATE);
}

if (require.main === module) main();

module.exports = { classify, readRelease, CODES, GateError, isSha, shasMatch };
