#!/usr/bin/env node
/** The command files are executable instructions. A key or flag named there
 *  that the script does not emit fails silently at the user's first real run
 *  — which is how `forwarder.location` (a key this script never emitted)
 *  survived review. These tests read the command files and check every
 *  reference against the script's actual behaviour. */
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');
const SCRIPT = join(ROOT, 'scripts', 'siem_preflight.mjs');
/* Resolve the forwarder the same way the commands do, rather than hardcoding
   a path: a path baked in here is one machine's path and nobody else's.
   With no forwarder these tests have no subject, so they SKIP — loudly, and
   without printing the all-held line, because a skip that reads like a pass
   is the failure mode this suite exists to catch elsewhere. */
let FWD = null;
try {
  FWD = execFileSync(process.execPath, [SCRIPT, '--print-dir'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim() || null;
} catch { FWD = null; }
if (!FWD) {
  console.log('strix-siem command-file tests\n');
  console.log('  SKIPPED — no @strixgov/siem-forwarder installation was found.');
  console.log('  These tests check the command files against the real script and the');
  console.log('  real forwarder CLI, so without one they verify NOTHING. Point at a');
  console.log('  checkout with STRIX_SIEM_FORWARDER_HOME to run them.\n');
  /* Exit 3, not 0. A skip that exits 0 is indistinguishable from a pass to
     every caller that reads an exit code — CI, a release script, a person
     running `&& echo ok`. This suite's whole purpose is catching claims that
     nothing stands behind, so it does not make one itself. Set
     STRIX_SIEM_ALLOW_SKIP=1 to opt into exit 0 where a skip is expected. */
  if (process.env.STRIX_SIEM_ALLOW_SKIP === '1') {
    console.log('  STRIX_SIEM_ALLOW_SKIP=1 — exiting 0 at the caller\'s request.\n');
    process.exit(0);
  }
  console.log('  Exiting 3 (skipped, not passed). Set STRIX_SIEM_ALLOW_SKIP=1');
  console.log('  if your caller should treat a skip as success.\n');
  process.exit(3);
}
let failures = 0;
const check = (ok, msg, d) => { console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${msg}`);
  if (!ok) { failures++; if (d) console.log(`        ${d}`); } };

const cmdFiles = readdirSync(join(ROOT, 'commands')).filter((f) => f.endsWith('.md'));
const allText = cmdFiles.map((f) => readFileSync(join(ROOT, 'commands', f), 'utf8')).join('\n');

console.log('strix-siem command-file tests\n');

// A command may only pass a flag the script actually recognises.
// This compares against the flags parsed out of the script's own source, not
// against the script's exit code: the script ignores unknown flags and exits
// 0, so an exit-code check here would pass for any string — including the
// `--print-dir)"` that the first draft of this test extracted and "verified".
const src = readFileSync(SCRIPT, 'utf8');
const known = new Set([...src.matchAll(/argv\.includes\('(--[a-z-]+)'\)|arg\('(--[a-z-]+)'/g)]
  .map((m) => m[1] || m[2]));
check(known.size >= 3, 'the recognised-flag set was parsed from the script',
  `parsed ${known.size}`);
const used = [...new Set([...allText.matchAll(/siem_preflight\.mjs"?\s+([^\n`|]*)/g)]
  .flatMap((m) => m[1].split(/\s+/))
  .map((t) => (t.match(/^(--[a-z-]+)/) || [])[1])   // strip trailing shell syntax
  .filter(Boolean))];
check(used.length > 0, 'at least one preflight flag was found in the commands',
  'the extraction matched nothing — it is not checking anything');
for (const f of used) check(known.has(f), `preflight recognises the flag a command passes: ${f}`,
  `not in ${[...known].join(' ')}`);
check(!/--totally-made-up/.test(allText), 'control: an invented flag is not present');

check(!/forwarder\.location/.test(allText),
  'no command references forwarder.location (the key that never existed)');

// Every forwarder subcommand a command invokes must be one its CLI documents.
const help = readFileSync(join(FWD, 'bin', 'strix-siem-forward.mjs'), 'utf8').slice(0, 4000);
for (const sub of [...new Set([...allText.matchAll(/strix-siem-forward\.mjs"?\s+([a-z-]+)/g)]
  .map((m) => m[1]))]) {
  check(help.includes(`strix-siem-forward ${sub}`),
    `the forwarder CLI documents the subcommand a command invokes: ${sub}`);
}

// A refusal command must not also hand over a runnable forward line unguarded.
const fwdCmd = readFileSync(join(ROOT, 'commands', 'siem-forward.md'), 'utf8');
check(/REFUSED/.test(fwdCmd) && /do not run the forwarder/i.test(fwdCmd),
  'siem-forward instructs a refusal, not a workaround');
check(!/--insecure/.test(allText), 'no command suggests disabling TLS verification');
check(!/SPLUNK_HEC_TOKEN=/.test(allText) && !/CROWDSTRIKE_HEC_TOKEN=/.test(allText),
  'no command assigns a credential value inline');

console.log(`\n${failures ? `${failures} failed` : 'all held'}`);
process.exit(failures ? 1 : 0);
