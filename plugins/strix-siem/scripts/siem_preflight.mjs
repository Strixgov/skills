#!/usr/bin/env node
/**
 * strix-siem preflight — locate the existing forwarder and report what is
 * permitted RIGHT NOW.
 *
 * This plugin ships no SIEM transport, no event schema, no signing and no
 * verification engine. All four already exist in
 * `packages/strixgov-siem-forwarder` and are the single source of truth. This
 * script's only jobs are to find that package, read its own release gates, and
 * refuse to imply more than those gates allow.
 *
 * It never reads, prints or transmits a credential value. It reports only
 * whether a variable NAME is set.
 *
 *   node siem_preflight.mjs [--forwarder <dir>] [--json]
 *
 * Exit: 0 preflight ran · 4 forwarder not found.
 * A non-zero exit is NOT used for "gates are open" — that is a finding to
 * report, not an error.
 */

import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

const argv = process.argv.slice(2);
const arg = (n, d = null) => { const i = argv.indexOf(n); return i === -1 ? d : argv[i + 1]; };
const asJson = argv.includes('--json');

/* Credential variable NAMES the forwarder documents. Values are never read. */
const CREDENTIAL_VARS = {
  splunk: ['SPLUNK_HEC_URL', 'SPLUNK_HEC_TOKEN', 'SPLUNK_HEC_INDEX',
           'SPLUNK_SEARCH_URL', 'SPLUNK_SEARCH_TOKEN'],
  crowdstrike: ['CROWDSTRIKE_HEC_URL', 'CROWDSTRIKE_HEC_URL_KEY',
                'CROWDSTRIKE_HEC_REGION', 'CROWDSTRIKE_HEC_TOKEN'],
};

/* Configuration the forwarder requires, as distinct from credentials. These
   decide whether a command can RUN at all, which is a different question from
   whether a gate permits it. The first version of this preflight reported
   `dryRun: true` from the gates alone; the forwarder then refused the shipped
   dry-run command for want of STRIX_SIEM_EXPECTED_TENANT, so a user met a
   refusal the preflight had just told them would not happen. */
const CONFIG_VARS = {
  'tenant scope': ['STRIX_SIEM_EXPECTED_TENANT'],
  'recipient authorization': ['STRIX_SIEM_RECIPIENT_POLICY_FILE',
                              'STRIX_SIEM_RECIPIENT_POLICY_PUBLIC_KEY_PEM',
                              'STRIX_SIEM_RECIPIENT_REVOCATIONS_FILE'],
};

const CANDIDATES = () => {
  const out = [];
  if (arg('--forwarder')) out.push(resolve(arg('--forwarder')));
  if (process.env.STRIX_SIEM_FORWARDER_HOME) out.push(resolve(process.env.STRIX_SIEM_FORWARDER_HOME));
  // Walk up from cwd looking for the monorepo package.
  let dir = process.cwd();
  for (let i = 0; i < 6; i++) {
    out.push(join(dir, 'packages', 'strixgov-siem-forwarder'));
    out.push(join(dir, 'node_modules', '@strixgov', 'siem-forwarder'));
    const up = resolve(dir, '..');
    if (up === dir) break;
    dir = up;
  }
  return out;
};

const locate = () => {
  for (const c of CANDIDATES()) {
    if (existsSync(join(c, 'package.json'))) {
      try {
        const pkg = JSON.parse(readFileSync(join(c, 'package.json'), 'utf8'));
        if (pkg.name === '@strixgov/siem-forwarder') return { dir: c, pkg };
      } catch { /* not it */ }
    }
  }
  return null;
};

const readGates = (dir) => {
  const p = join(dir, 'distribution', 'release-gates.json');
  if (!existsSync(p)) return null;
  try { return JSON.parse(readFileSync(p, 'utf8')); } catch { return null; }
};

const flattenGates = (g) => {
  const rows = [];
  const push = (scope, list) => {
    for (const i of (list || [])) {
      if (i && i.id) rows.push({ scope, id: i.id, status: i.status || 'UNKNOWN',
                                 category: i.category || null,
                                 requirement: i.requirement || '', owner: i.owner || null });
    }
  };
  push('common', g.common);
  /* `channels` is an ARRAY of channel objects, each carrying its gates under
     `items`. The first version of this looked for `.gates` on an OBJECT, so it
     matched nothing and silently dropped every channel gate — 24 of the 38 in
     the file, 18 of them NOT_MET — while /siem-gates promised "the full gate
     table". A shape mismatch that drops rows reports a smaller, more
     flattering picture and looks identical to a file with no channels.
     Found by independent audit 2026-12-15. */
  const channels = Array.isArray(g.channels) ? g.channels
    : (g.channels && typeof g.channels === 'object'
        ? Object.entries(g.channels).map(([channel, v]) => ({ channel, ...(Array.isArray(v) ? { items: v } : v) }))
        : []);
  for (const c of channels) {
    push(c.channel || c.name || c.id || 'channel', c.items || c.gates);
  }
  return rows;
};

const configState = () => {
  const out = {};
  for (const [group, vars] of Object.entries(CONFIG_VARS)) {
    out[group] = vars.map((v) => ({ name: v, set: Boolean(process.env[v]) }));
  }
  return out;
};

const credentialState = () => {
  const out = {};
  for (const [dialect, vars] of Object.entries(CREDENTIAL_VARS)) {
    out[dialect] = vars.map((v) => ({ name: v, set: Boolean(process.env[v]) }));
  }
  return out;
};

const specimens = (dir) => {
  const d = join(dir, 'specimens');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((x) => existsSync(join(d, x, 'MANIFEST.md')));
};

const runTests = (dir, pkg) => {
  /* Run the command the package itself declares, never one guessed here. A
     guessed invocation measures something the package does not define: the
     first draft of this ran `node --test test/` and reported 1 test / 1 fail
     against a suite that actually has 105 passing, which would have been
     read as a broken forwarder. */
  const script = pkg && pkg.scripts && pkg.scripts.test;
  if (!script) return { skipped: 'the package declares no test script' };
  try {
    const out = execFileSync(script, {
      cwd: dir, encoding: 'utf8', shell: true,
      stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
    });
    return { command: script, ...parseTap(out) };
  } catch (e) {
    const out = (e.stdout || '') + (e.stderr || '');
    const parsed = parseTap(out);
    if (parsed.total == null) {
      return { command: script, error: 'the suite could not be run here', total: null,
               pass: null, fail: null };
    }
    return { command: script, ...parsed };
  }
};
const parseTap = (out) => {
  const g = (re) => { const m = out.match(re); return m ? Number(m[1]) : null; };
  return { total: g(/# tests (\d+)/), pass: g(/# pass (\d+)/), fail: g(/# fail (\d+)/) };
};

const found = locate();
if (!found) {
  /* The missing-dependency message has to be truthful about WHY it is missing,
     because the honest answer is not "you forgot to install it". The forwarder
     is private and UNLICENSED, it is not on npm, and it is not in the public
     Strixgov/strix mirror (all three observed 2026-12-15). So `npm install`
     cannot work and no amount of searching will find it; the only route is an
     authorized provisioning request. Saying "point it at a checkout" alone
     would send a reader looking for something that is not there. */
  const msg = [
    'the Strix SIEM forwarder was not found, and it cannot be fetched.',
    '',
    '  @strixgov/siem-forwarder is a private, UNLICENSED package. It is not on npm',
    '  and it is not in the public Strixgov/strix mirror, so there is nothing to',
    '  install. This plugin drives an authorized installation; it ships none of it.',
    '',
    '  If you already have one, point at it:',
    '    --forwarder <dir>   or   STRIX_SIEM_FORWARDER_HOME=<dir>',
    '',
    '  If you do not, this plugin is an operator and authorized design-partner',
    '  preview. Request provisioning from Strix at hello@strixgov.com, naming the',
    '  SIEM you intend to forward to. Nothing here provisions credentials or',
    '  downloads restricted code on your behalf.',
  ].join('\n');
  if (asJson) console.log(JSON.stringify({
    ok: false,
    error: msg,
    dependency: {
      package: '@strixgov/siem-forwarder',
      bundled: false,
      onNpm: false,
      inPublicMirror: false,
      observedOn: '2026-12-15',
      obtainBy: 'authorized provisioning request to hello@strixgov.com',
      audience: 'operator and authorized design-partner preview',
    },
    searched: CANDIDATES(),
  }, null, 2));
  else console.error(msg + '\n\nsearched:\n  ' + CANDIDATES().join('\n  '));
  process.exit(4);
}

/* --print-dir so a command file never embeds a JSON path. The first draft of
   the command docs reached for `forwarder.location`, which this script does
   not emit: the extraction produced an empty string and the CLI would have
   been invoked against `/bin/strix-siem-forward.mjs`. A flag that prints the
   one value cannot drift from the shape of the report. */
if (argv.includes('--print-dir')) { process.stdout.write(found.dir + '\n'); process.exit(0); }


const { dir, pkg } = found;
const gatesDoc = readGates(dir);
const gates = gatesDoc ? flattenGates(gatesDoc) : [];
const open = gates.filter((g) => g.status !== 'MET');
const met = gates.filter((g) => g.status === 'MET');
const creds = credentialState();
const tests = argv.includes('--no-tests') ? null : runTests(dir, pkg);

/* The disposition is derived from the gates, never asserted. Local work the
   gates do not restrict stays available; anything that leaves the boundary
   does not, while a gate that governs it is open. */
const licenceOpen = open.some((g) => g.category === 'legal' || /licen[cs]e/i.test(g.requirement));
const ownerHold = open.some((g) => /hold released by the owner/i.test(g.requirement));
/* Two different dry runs, because the forwarder treats them differently and
   conflating them is how a user meets a refusal nobody warned them about.
   A dry run that writes NO artifact is an inert preview: nothing leaves the
   process, and it runs with nothing configured. A dry run that writes --out or
   --report is a disclosure in the forwarder's own model — it requires the
   tenant scope to be frozen first, and then requires the recipient to be
   authorized against a resolvable destination. So it needs most of what a real
   forward needs, and reporting it as "dry run: yes" would be false. */
const tenantScoped = Boolean(process.env.STRIX_SIEM_EXPECTED_TENANT);
const destinationResolvable = Boolean(
  process.env.SPLUNK_HEC_URL || process.env.CROWDSTRIKE_HEC_URL || process.env.CROWDSTRIKE_HEC_URL_KEY);

const permitted = {
  inspect: true,
  inertPreview: true,
  dryRunWritingArtifacts: !tenantScoped
    ? 'REFUSED_UNCONFIGURED: set STRIX_SIEM_EXPECTED_TENANT'
    : !destinationResolvable
      ? 'REFUSED_UNCONFIGURED: recipient authorization needs a resolvable destination (SPLUNK_HEC_URL or CROWDSTRIKE_HEC_URL)'
      : (ownerHold || licenceOpen) ? 'REFUSED' : 'GATED_BY_OPERATOR',
  /* The same defect dryRunWritingArtifacts had, left in a sibling: the
     rehearsal exits 4 without STRIX_SIEM_EXPECTED_TENANT, so reporting it as
     flatly available promised something that refuses. Fixing one instance of a
     class and presenting it as a class-level insight is what happened the
     first time; this is the rest of the class. Found by independent audit. */
  localRehearsal: tenantScoped
    ? true
    : 'REFUSED_UNCONFIGURED: set STRIX_SIEM_EXPECTED_TENANT to the records\' signed tenant',
  reverifyLocalFile: true,
  forwardToRealDestination: !ownerHold && !licenceOpen ? 'GATED_BY_OPERATOR' : 'REFUSED',
  redistributeTheForwarder: licenceOpen ? 'REFUSED' : 'GATED_BY_OPERATOR',
};

const result = {
  ok: true,
  forwarder: { dir, name: pkg.name, version: pkg.version,
               private: pkg.private === true, license: pkg.license || null },
  tests,
  gates: { total: gates.length, met: met.length, open: open.length,
           openIds: open.map((g) => g.id), rows: gates },
  configuration: configState(),
  claimCeiling: gatesDoc ? gatesDoc.claimCeiling || null : null,
  decision: gatesDoc ? gatesDoc.decision || null : null,
  specimens: specimens(dir),
  credentials: creds,
  permitted,
};

if (asJson) { console.log(JSON.stringify(result, null, 2)); process.exit(0); }

const L = [];
L.push(`Strix SIEM forwarder — preflight\n`);
L.push(`  package   ${pkg.name} ${pkg.version}`);
L.push(`  location  ${dir}`);
L.push(`  licence   ${pkg.license}${pkg.private === true ? ' (private)' : ''}`);
if (tests) {
  if (tests.skipped) L.push(`  tests     not run — ${tests.skipped}`);
  else if (tests.error) L.push(`  tests     not run — ${tests.error}`);
  else L.push(`  tests     ${tests.pass}/${tests.total} pass, ${tests.fail} fail`);
}
L.push('');
L.push(`  release gates: ${met.length} MET, ${open.length} open`);
for (const g of open) L.push(`    ${g.id.padEnd(5)} ${String(g.status).padEnd(9)} ${g.requirement.slice(0, 80)}`);
L.push('');
L.push('  configuration (names only — values are never read):');
for (const [group, vars] of Object.entries(result.configuration)) {
  const on = vars.filter((v) => v.set).map((v) => v.name);
  L.push(`    ${group.padEnd(24)} ${on.length ? on.join(', ') : 'none set'}`);
}
L.push('');
L.push('  credentials configured (names only — values are never read):');
for (const [d, vars] of Object.entries(creds)) {
  const on = vars.filter((v) => v.set).map((v) => v.name);
  L.push(`    ${d.padEnd(12)} ${on.length ? on.join(', ') : 'none set'}`);
}
L.push('');
L.push('  permitted right now:');
for (const [k, v] of Object.entries(permitted)) {
  L.push(`    ${k.padEnd(26)} ${v === true ? 'yes' : v}`);
}
if (result.claimCeiling) {
  L.push('');
  L.push('  claim ceiling (from the package, not from this plugin):');
  L.push('    ' + String(result.claimCeiling).slice(0, 300));
}
L.push('');
L.push('  This plugin ships no transport, schema, signing or verifier. It drives the');
L.push('  package above. A gate that is open is a finding to report, not an error to');
L.push('  work around, and nothing here releases one.');
console.log(L.join('\n'));
process.exit(0);
