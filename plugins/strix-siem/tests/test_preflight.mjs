#!/usr/bin/env node
/** Regression tests for the preflight. Each asserts a claim the plugin makes. */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const SCRIPT = resolve(import.meta.dirname, '..', 'scripts', 'siem_preflight.mjs');
let failures = 0;
const check = (ok, msg, detail) => {
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${msg}`);
  if (!ok) { failures++; if (detail) console.log(`        ${detail}`); }
};
const run = (args, cwd) => {
  try {
    return { code: 0, out: execFileSync(process.execPath, [SCRIPT, ...args],
      { cwd, encoding: 'utf8', timeout: 300000, stdio: ['ignore', 'pipe', 'pipe'] }) };
  } catch (e) { return { code: e.status, out: (e.stdout || '') + (e.stderr || '') }; }
};

/* A fake forwarder: same package name, gates with one open legal gate. */
const fake = (gates) => {
  const d = mkdtempSync(join(tmpdir(), 'fwd-'));
  writeFileSync(join(d, 'package.json'), JSON.stringify({
    name: '@strixgov/siem-forwarder', version: '9.9.9', private: true,
    license: 'UNLICENSED', scripts: {},
  }));
  mkdirSync(join(d, 'distribution'), { recursive: true });
  writeFileSync(join(d, 'distribution', 'release-gates.json'), JSON.stringify(gates));
  return d;
};

console.log('strix-siem preflight tests\n');

// 1. Absent forwarder refuses with exit 4 and does not pretend.
{
  const empty = mkdtempSync(join(tmpdir(), 'empty-'));
  const r = run(['--json'], empty);
  const ok = r.code === 4 && /was not found/.test(r.out);
  check(ok, 'an absent forwarder exits 4 and says so', `code=${r.code}`);
  check(!/ok": true/.test(r.out), 'an absent forwarder never reports ok');
  rmSync(empty, { recursive: true, force: true });
}

// 2. An open legal gate refuses redistribution.
{
  const d = fake({ common: [
    { id: 'C7', category: 'legal', status: 'NOT_MET', requirement: 'Licence decision for every distributed artifact' },
    { id: 'C1', category: 'evidence', status: 'MET', requirement: 'round trip' }] });
  const r = run(['--forwarder', d, '--json', '--no-tests'], process.cwd());
  const j = JSON.parse(r.out);
  check(j.permitted.redistributeTheForwarder === 'REFUSED',
    'an open licence gate refuses redistribution', JSON.stringify(j.permitted));
  check(j.permitted.forwardToRealDestination === 'REFUSED',
    'an open licence gate also refuses forwarding to a real destination');
  check(j.permitted.inertPreview === true && j.permitted.inspect === true,
    'local inspection and the inert preview stay available — an open gate stops transmission, it is not a lockout');
  rmSync(d, { recursive: true, force: true });
}

// 3. An owner hold alone refuses forwarding.
{
  const d = fake({ common: [
    { id: 'C14', category: 'process', status: 'NOT_MET', requirement: 'Clause 1 main hold released by the owner' }] });
  const j = JSON.parse(run(['--forwarder', d, '--json', '--no-tests'], process.cwd()).out);
  check(j.permitted.forwardToRealDestination === 'REFUSED',
    'an owner hold refuses forwarding even with the licence settled');
  rmSync(d, { recursive: true, force: true });
}

// 4. All gates met: forwarding becomes the operator's call, never automatic.
{
  const d = fake({ common: [{ id: 'C1', category: 'evidence', status: 'MET', requirement: 'round trip' }] });
  const j = JSON.parse(run(['--forwarder', d, '--json', '--no-tests'], process.cwd()).out);
  check(j.permitted.forwardToRealDestination === 'GATED_BY_OPERATOR',
    'with every gate met, forwarding is still the operator\'s decision, never automatic',
    JSON.stringify(j.permitted));
  rmSync(d, { recursive: true, force: true });
}

// 5. Credential VALUES are never emitted.
{
  const d = fake({ common: [] });
  const secret = 'hec-token-SHOULD-NEVER-APPEAR-9f3a';
  const env = { ...process.env, SPLUNK_HEC_TOKEN: secret };
  let out = '';
  try {
    out = execFileSync(process.execPath, [SCRIPT, '--forwarder', d, '--json', '--no-tests'],
      { encoding: 'utf8', env, timeout: 60000 });
  } catch (e) { out = (e.stdout || '') + (e.stderr || ''); }
  check(!out.includes(secret), 'a credential value never reaches the output');
  check(/"SPLUNK_HEC_TOKEN"/.test(out) && /"set": true/.test(out),
    'the variable NAME and whether it is set are reported');
  rmSync(d, { recursive: true, force: true });
}

// 6. The two dry runs are reported apart, and the artifact form is gated on
//    configuration rather than on gates alone. This is the assertion that was
//    missing when the shipped /siem-dryrun command failed on first use.
{
  const d = fake({ common: [] });
  const base = { ...process.env };
  delete base.STRIX_SIEM_EXPECTED_TENANT; delete base.SPLUNK_HEC_URL;
  delete base.CROWDSTRIKE_HEC_URL; delete base.CROWDSTRIKE_HEC_URL_KEY;
  const run = (env) => JSON.parse(execFileSync(process.execPath,
    [SCRIPT, '--forwarder', d, '--json', '--no-tests'], { encoding: 'utf8', env }));

  const bare = run(base);
  check(bare.permitted.inertPreview === true,
    'an inert preview is available with nothing configured');
  check(String(bare.permitted.dryRunWritingArtifacts).startsWith('REFUSED_UNCONFIGURED')
    && /STRIX_SIEM_EXPECTED_TENANT/.test(bare.permitted.dryRunWritingArtifacts),
    'writing artifacts is refused by name when the tenant scope is unset',
    String(bare.permitted.dryRunWritingArtifacts));
  check(bare.permitted.dryRun === undefined,
    'the old undifferentiated dryRun key is gone, not merely renamed alongside');

  const tenantOnly = run({ ...base, STRIX_SIEM_EXPECTED_TENANT: 'academy' });
  check(/resolvable destination/.test(String(tenantOnly.permitted.dryRunWritingArtifacts)),
    'tenant scope alone is not enough — recipient authorization still needs a destination',
    String(tenantOnly.permitted.dryRunWritingArtifacts));

  const full = run({ ...base, STRIX_SIEM_EXPECTED_TENANT: 'academy',
                     SPLUNK_HEC_URL: 'https://example.invalid/services/collector' });
  check(full.permitted.dryRunWritingArtifacts === 'GATED_BY_OPERATOR',
    'with gates met and configuration present, the artifact form is the operator\'s call',
    String(full.permitted.dryRunWritingArtifacts));

  check(bare.configuration['tenant scope'][0].name === 'STRIX_SIEM_EXPECTED_TENANT',
    'configuration variables are reported by name');
  rmSync(d, { recursive: true, force: true });
}

// 7. CDR-1: the missing-dependency message must be truthful and actionable.
//    "not found" alone sends a reader hunting for something that is not on npm
//    and not in the public mirror. These assert the three facts and the route.
{
  const empty = mkdtempSync(join(tmpdir(), 'empty-'));
  const text = run(['--forwarder', join(empty, 'nope')], empty);
  const json = run(['--forwarder', join(empty, 'nope'), '--json'], empty);
  const j = JSON.parse(json.out);

  check(/not on npm/i.test(text.out) && /public\s+\S*\s*mirror/i.test(text.out),
    'the refusal says the package is on neither npm nor the public mirror');
  check(/hello@strixgov\.com/.test(text.out),
    'the refusal names an authorized provisioning route');
  check(/design-partner\s+preview/i.test(text.out),
    'the refusal states the audience rather than implying general availability');
  check(/Nothing here provisions credentials|downloads restricted code/i.test(text.out),
    'the refusal states what it will NOT do on the user\'s behalf');
  check(!/npm install @strixgov\/siem-forwarder/.test(text.out),
    'the refusal never suggests an install command that cannot work');
  check(j.dependency && j.dependency.onNpm === false && j.dependency.inPublicMirror === false
    && j.dependency.bundled === false,
    'the machine-readable branch carries the same three facts',
    JSON.stringify(j.dependency));
  check(j.dependency.obtainBy && /hello@strixgov\.com/.test(j.dependency.obtainBy),
    'the machine-readable branch carries the provisioning route');
  check(text.code === 4 && json.code === 4,
    'both branches still exit 4 — a disclosure is not a success');
  rmSync(empty, { recursive: true, force: true });
}

// 8. The refusals must be DERIVED, not keyed on the ids that happen to be
//    open today. Independent audit replaced both derivations with
//    `g.id === 'C7'` / `g.id === 'C14'` — pure hardcoding — and the whole
//    suite still printed "all held", because every fixture reused the real
//    ids. A fixture that cannot tell derivation from hardcoding is the
//    vacuous-pass class this suite exists to catch.
{
  const d = fake({ common: [
    // deliberately NOT C7: a legal gate under an unrelated id
    { id: 'Z9', category: 'legal', status: 'NOT_MET', requirement: 'Trademark clearance for the listing name' },
    { id: 'C1', category: 'evidence', status: 'MET', requirement: 'round trip' }] });
  const j = JSON.parse(run(['--forwarder', d, '--json', '--no-tests'], process.cwd()).out);
  check(j.permitted.redistributeTheForwarder === 'REFUSED',
    'a legal gate under an unfamiliar id still refuses redistribution (derivation, not an id list)',
    JSON.stringify(j.permitted));
  rmSync(d, { recursive: true, force: true });
}
{
  const d = fake({ common: [
    // deliberately NOT C14: the owner-hold wording under an unrelated id
    { id: 'Q1', category: 'process', status: 'NOT_MET', requirement: 'Clause 1 main hold released by the owner' },
    { id: 'C1', category: 'evidence', status: 'MET', requirement: 'round trip' }] });
  const j = JSON.parse(run(['--forwarder', d, '--json', '--no-tests'], process.cwd()).out);
  check(j.permitted.forwardToRealDestination === 'REFUSED',
    'an owner hold under an unfamiliar id still refuses forwarding (derivation, not an id list)',
    JSON.stringify(j.permitted));
  rmSync(d, { recursive: true, force: true });
}

// 9. Channel gates must be reported. They were silently dropped: `channels` is
//    an array of objects carrying `items`, and the flattener looked for
//    `.gates` on an object, so /siem-gates promised the full table and showed
//    14 of 38 — a smaller, more flattering picture.
{
  const d = fake({
    common: [{ id: 'C1', category: 'evidence', status: 'MET', requirement: 'round trip' }],
    channels: [{ channel: 'Somewhere', items: [
      { id: 'S1', status: 'NOT_MET', requirement: 'channel requirement one' },
      { id: 'S2', status: 'MET', requirement: 'channel requirement two' }] }],
  });
  const j = JSON.parse(run(['--forwarder', d, '--json', '--no-tests'], process.cwd()).out);
  check(j.gates.total === 3, 'channel gates are counted, not dropped', `total=${j.gates.total}`);
  check(j.gates.rows.some((r) => r.scope === 'Somewhere' && r.id === 'S1'),
    'a channel gate keeps its channel as its scope');
  check(j.gates.openIds.includes('S1'), 'an open channel gate is reported open');
  rmSync(d, { recursive: true, force: true });
}

// 10. localRehearsal is gated on configuration, like its sibling.
{
  const d = fake({ common: [] });
  const base = { ...process.env }; delete base.STRIX_SIEM_EXPECTED_TENANT;
  const bare = JSON.parse(execFileSync(process.execPath, [SCRIPT, '--forwarder', d, '--json', '--no-tests'],
    { encoding: 'utf8', env: base }));
  check(String(bare.permitted.localRehearsal).startsWith('REFUSED_UNCONFIGURED'),
    'the rehearsal is not reported available without the signed tenant',
    String(bare.permitted.localRehearsal));
  const set = JSON.parse(execFileSync(process.execPath, [SCRIPT, '--forwarder', d, '--json', '--no-tests'],
    { encoding: 'utf8', env: { ...base, STRIX_SIEM_EXPECTED_TENANT: 'academy prod' } }));
  check(set.permitted.localRehearsal === true, 'with the tenant set it is available');
  rmSync(d, { recursive: true, force: true });
}

console.log(`\n${failures ? `${failures} failed` : 'all held'}`);
process.exit(failures ? 1 : 0);
