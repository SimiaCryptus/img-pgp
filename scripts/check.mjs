#!/usr/bin/env node
/**
 * Fail-at-end local & CI quality gate for Visual Key Protocol (img-pgp).
 *
 *   node scripts/check.mjs                          # run all gates
 *   node scripts/check.mjs --only wasm-parity,theme # subset
 *   node scripts/check.mjs --skip theme             # skip specific gate(s)
 */
import { spawn } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const themecadCli = path.resolve(root, '../../.themecad/themecad.mjs');

const { values: args } = parseArgs({
  options: {
    only: { type: 'string' },
    skip: { type: 'string' },
    'fail-fast': { type: 'boolean', default: false },
  },
});

const ALL_STEPS = [
  {
    name: 'rust-fmt',
    cmd: 'cargo fmt --all -- --check',
    fix: 'cargo fmt --all',
  },
  {
    name: 'rust-clippy',
    cmd: 'cargo clippy --all-targets -- -D warnings',
  },
  {
    name: 'rust-test',
    cmd: 'cargo test --workspace --locked',
  },
  {
    name: 'rust-nostd',
    cmd: 'cargo check -p vkp-core --no-default-features',
  },
  {
    name: 'wasm-parity',
    cmd: 'node scripts/test-wasm.mjs',
  },
  {
    name: 'vkp-lib',
    cmd: `node -e "import('node:fs').then(async fs => { const { createVkpClientFromBytes } = await import('./web/vkp-lib.mjs'); const c = await createVkpClientFromBytes(fs.readFileSync('./web/vkp.wasm')); const png = c.syntheticPng(3); const id = c.keygen({ pngBytes: png, userId: 'Check <c@example.com>' }); const r = c.verifyBundle(id.bundleBytes); if (!r.report.valid || r.report.tier !== 'tier1_full_png') process.exit(1); console.log('PASS: vkp-lib.mjs wrapper verified Tier 1 round-trip'); })"`,
  },
];

if (existsSync(themecadCli)) {
  ALL_STEPS.push({
    name: 'theme',
    cmd: `node "${themecadCli}" inspect theme.themecad.js --strict --json`,
    fix: `node "${themecadCli}" solve theme.themecad.js --strict --json`,
  });
}

const parseList = (val) =>
  val
    ? val
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

const only = parseList(args.only);
const skip = parseList(args.skip);
const steps = ALL_STEPS.filter(
  (s) => (only.length === 0 || only.includes(s.name)) && !skip.includes(s.name)
);

function runStep(step) {
  return new Promise((resolve) => {
    const start = performance.now();
    const child = spawn(step.cmd, {
      cwd: root,
      shell: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout.on('data', (buf) => process.stdout.write(buf));
    child.stderr.on('data', (buf) => process.stderr.write(buf));
    child.on('close', (code) => {
      resolve({
        name: step.name,
        cmd: step.cmd,
        fix: step.fix ?? null,
        status: code === 0 ? 'pass' : 'fail',
        code: code ?? 1,
        durationMs: Math.round(performance.now() - start),
      });
    });
  });
}

const results = [];
for (const step of steps) {
  console.log(`\n==> [${step.name}] ${step.cmd}`);
  const res = await runStep(step);
  results.push(res);
  if (args['fail-fast'] && res.status === 'fail') break;
}

const reportsDir = path.join(root, 'reports');
mkdirSync(reportsDir, { recursive: true });
writeFileSync(
  path.join(reportsDir, 'check-summary.json'),
  JSON.stringify({ generatedAt: new Date().toISOString(), results }, null, 2) + '\n',
  'utf8'
);

console.log('\n=== Check Summary ===');
for (const r of results) {
  const badge = r.status === 'pass' ? 'PASS' : 'FAIL';
  const sec = (r.durationMs / 1000).toFixed(2);
  console.log(`  ${badge.padEnd(5)} ${r.name.padEnd(14)} (${sec}s)`);
}

if (process.env.GITHUB_STEP_SUMMARY) {
  const lines = [
    '## Visual Key Protocol (`img-pgp`) Quality Gate',
    '',
    '| Gate | Status | Duration |',
    '| :--- | :---: | ---: |',
    ...results.map(
      (r) =>
        `| \`${r.name}\` | ${r.status === 'pass' ? 'PASS' : 'FAIL'} | ${(r.durationMs / 1000).toFixed(2)}s |`
    ),
    '',
  ];
  appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join('\n'), 'utf8');
}

const failed = results.filter((r) => r.status === 'fail');
if (failed.length > 0) {
  if (process.env.GITHUB_ACTIONS === 'true') {
    for (const f of failed) {
      console.log(`::error::Quality gate "${f.name}" failed (exit ${f.code})`);
    }
  }
  process.exit(1);
}
