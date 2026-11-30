#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 FIBEMATE Contributors
//
// Freeze must mean "do not publish", not "do not build".
//
// release-train.yml states that a frozen train still builds a stable candidate
// as a draft. That was untrue while release.yml's release-check consumed
// RELEASE_TRAIN_FROZEN: the whole workflow was skipped, so no draft appeared.
// The comment and the behaviour disagreed, and nothing failed. This gate pins
// the contract to the files:
//
//   - release-check must not read RELEASE_TRAIN_FROZEN;
//   - publish may run while frozen only for draft=true;
//   - release-train may invoke release.yml for a draft while frozen;
//   - promotion stays blocked while frozen;
//   - publish completes an existing release instead of failing on create, and
//     never overwrites a published asset.
//
// Usage: node scripts/check-release-freeze-contract.cjs [--self-test]
// Exit codes: 0 contract holds, 1 violation, 2 usage or read error.
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const FILES = {
  release: path.join(ROOT, '.github', 'workflows', 'release.yml'),
  train: path.join(ROOT, '.github', 'workflows', 'release-train.yml'),
  promote: path.join(ROOT, '.github', 'workflows', 'release-promote.yml'),
};

const EXPECTED_PUBLISH = "${{ vars.RELEASE_TRAIN_FROZEN != 'true' || inputs.draft == true }}";
const EXPECTED_PROMOTE = "${{ vars.RELEASE_TRAIN_FROZEN != 'true' }}";

function jobBlock(src, name) {
  const lines = src.split(/\r?\n/);
  const start = lines.findIndex((line) => new RegExp(`^  ${name}:\\s*$`).test(line));
  if (start < 0) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^  [A-Za-z0-9_-]+:\s*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

function conditionOf(block) {
  const m = /^ {4}if:\s*(.+)$/m.exec(block || '');
  return m ? m[1].trim() : null;
}

const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim();

function validate(docs) {
  const errors = [];
  const check = jobBlock(docs.release, 'release-check');
  const publish = jobBlock(docs.release, 'publish');
  const trainRelease = jobBlock(docs.train, 'release');
  const promote = jobBlock(docs.promote, 'promote');

  if (!check) {
    errors.push('release.yml: job release-check not found');
  } else if (check.includes('RELEASE_TRAIN_FROZEN')) {
    errors.push('release.yml: release-check reads RELEASE_TRAIN_FROZEN; a frozen train could not build a draft');
  }

  if (!publish) {
    errors.push('release.yml: job publish not found');
  } else if (norm(conditionOf(publish)) !== norm(EXPECTED_PUBLISH)) {
    errors.push(`release.yml: publish condition is ${JSON.stringify(conditionOf(publish))}; expected ${JSON.stringify(EXPECTED_PUBLISH)}`);
  }

  if (publish) {
    if (!publish.includes('already exists; completing it in place')) {
      errors.push('release.yml: publish does not recognise an existing release; a tag push would fail on create');
    }
    if (!publish.includes('gh release upload "$RELEASE_TAG"')) {
      errors.push('release.yml: publish does not fill missing assets on an existing release');
    }
    if (publish.includes('--clobber')) {
      errors.push('release.yml: publish can overwrite assets; published bytes must stay immutable');
    }
  }

  if (!trainRelease) {
    errors.push('release-train.yml: job release not found');
  } else if (!norm(conditionOf(trainRelease)).includes("needs.prepare.outputs.draft == 'true' || vars.RELEASE_TRAIN_FROZEN != 'true'")) {
    errors.push('release-train.yml: release job no longer allows a draft while frozen');
  }

  if (!promote) {
    errors.push('release-promote.yml: job promote not found');
  } else if (norm(conditionOf(promote)) !== norm(EXPECTED_PROMOTE)) {
    errors.push('release-promote.yml: promotion is no longer blocked while frozen');
  }
  return errors;
}

function load() {
  return {
    release: fs.readFileSync(FILES.release, 'utf8'),
    train: fs.readFileSync(FILES.train, 'utf8'),
    promote: fs.readFileSync(FILES.promote, 'utf8'),
  };
}

function selfTest() {
  const docs = load();
  let fails = 0;
  let total = 0;

  total += 1;
  const clean = validate(docs);
  if (clean.length) {
    fails += 1;
    console.log(`FAIL current files -> ${clean.join(' | ')}`);
  } else {
    console.log('PASS current files satisfy the contract');
  }

  const expectFail = (name, mutated, needle) => {
    total += 1;
    const errors = validate(mutated);
    const ok = errors.some((e) => e.includes(needle));
    if (!ok) fails += 1;
    console.log(`${ok ? 'PASS' : 'FAIL'} ${name}`);
    if (!ok) console.log(`  errors: ${errors.join(' | ') || '(none)'}`);
  };

  expectFail(
    'regression: freeze on release-check is rejected',
    {
      ...docs,
      release: docs.release.replace(
        '  release-check:\n',
        "  release-check:\n    if: ${{ vars.RELEASE_TRAIN_FROZEN != 'true' }}\n"
      ),
    },
    'release-check reads RELEASE_TRAIN_FROZEN'
  );
  expectFail(
    'regression: freeze-only publish gate is rejected',
    { ...docs, release: docs.release.replace(EXPECTED_PUBLISH, EXPECTED_PROMOTE) },
    'publish condition is'
  );
  expectFail(
    'regression: train blocking drafts while frozen is rejected',
    {
      ...docs,
      train: docs.train.replace(
        "(needs.prepare.outputs.draft == 'true' || vars.RELEASE_TRAIN_FROZEN != 'true')",
        '(vars.RELEASE_TRAIN_FROZEN != \'true\')'
      ),
    },
    'no longer allows a draft while frozen'
  );
  expectFail(
    'regression: promoting while frozen is rejected',
    { ...docs, promote: docs.promote.replace(EXPECTED_PROMOTE, '${{ true }}') },
    'promotion is no longer blocked'
  );
  expectFail(
    'regression: unconditional create on an existing release is rejected',
    {
      ...docs,
      release: docs.release.replace(
        'echo "release $RELEASE_TAG already exists; completing it in place"',
        'echo "creating the release"'
      ),
    },
    'does not recognise an existing release'
  );
  expectFail(
    'regression: overwriting published assets is rejected',
    {
      ...docs,
      release: docs.release.replace(
        'gh release upload "$RELEASE_TAG" "$f"',
        'gh release upload "$RELEASE_TAG" "$f" --clobber'
      ),
    },
    'published bytes must stay immutable'
  );

  console.log(fails === 0 ? `SELF-TEST OK (${total}/${total})` : `SELF-TEST FAILED (${fails}/${total})`);
  process.exit(fails === 0 ? 0 : 1);
}

function main() {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log('usage: node scripts/check-release-freeze-contract.cjs [--self-test]');
    return;
  }
  if (args.includes('--self-test')) return selfTest();
  if (args.length) {
    console.error(`unknown argument: ${args[0]}`);
    process.exit(2);
  }
  let docs;
  try {
    docs = load();
  } catch (e) {
    console.error(`read error: ${e.message}`);
    process.exit(2);
  }
  const errors = validate(docs);
  if (errors.length) {
    for (const e of errors) console.error(`::error::${e}`);
    process.exit(1);
  }
  console.log('OK: freeze blocks publication, not draft builds');
}

if (require.main === module) main();
module.exports = { validate, jobBlock, conditionOf };
