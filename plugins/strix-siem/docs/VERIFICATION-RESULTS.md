# Regression and independent-verification results

Captured 2026-12-15T16:30:59Z by running the commands shown.
Every number below is output, not recollection.

## 1. The forwarder, by its own declared test command

```
$ cd packages/strixgov-siem-forwarder && npm test
# skipped 0
# todo 0
# duration_ms 2485.32265
npm notice
npm notice New major version of npm available! 10.9.9 -> 12.2.3
npm notice Changelog: https://github.com/npm/cli/releases/tag/v12.2.3
npm notice To update run: npm install -g npm@12.2.3
npm notice
```

One prerequisite, recorded because it is a change made to a repository
this work did not author: the package depends on `@strixgov/verifier`
as a workspace dependency and the checkout had no `node_modules`, so 17
of 73 failed at import. That is not a code defect. It was resolved by
symlinking the sibling package:

```
mkdir -p node_modules/@strixgov
ln -sfn ../../strixgov-verifier node_modules/@strixgov/verifier
```

## 2. The plugin — preflight behaviour

```
$ node tests/test_preflight.mjs
strix-siem preflight tests

  PASS  an absent forwarder exits 4 and says so
  PASS  an absent forwarder never reports ok
  PASS  an open licence gate refuses redistribution
  PASS  an open licence gate also refuses forwarding to a real destination
  PASS  local inspection and dry-run stay available — an open gate is not a lockout
  PASS  an owner hold refuses forwarding even with the licence settled
  PASS  with every gate met, forwarding is still the operator's decision, never automatic
  PASS  a credential value never reaches the output
  PASS  the variable NAME and whether it is set are reported

all held
```

## 3. The plugin — command files against the real script and CLI

```
$ node tests/test_commands.mjs
strix-siem command-file tests

  PASS  the recognised-flag set was parsed from the script
  PASS  at least one preflight flag was found in the commands
  PASS  preflight recognises the flag a command passes: --json
  PASS  preflight recognises the flag a command passes: --no-tests
  PASS  preflight recognises the flag a command passes: --print-dir
  PASS  control: an invented flag is not present
  PASS  no command references forwarder.location (the key that never existed)
  PASS  the forwarder CLI documents the subcommand a command invokes: forward
  PASS  the forwarder CLI documents the subcommand a command invokes: reverify
  PASS  the forwarder CLI documents the subcommand a command invokes: verify-delivery
  PASS  siem-forward instructs a refusal, not a workaround
  PASS  no command suggests disabling TLS verification
  PASS  no command assigns a credential value inline

all held
```

## 4. Mutation checks — proof the tests can fail

A green suite is worth nothing until a plant makes it red. Each of these was
planted into the real file, observed, and reverted.

| Plant | Caught by |
|---|---|
| licence gate open → still permits redistribution | `an open licence gate refuses redistribution` |
| owner hold open → still permits forwarding | `an owner hold refuses forwarding…` |
| all gates met → permits forwarding outright | `…forwarding is still the operator's decision` |
| credential value into the report | `a credential value never reaches the output` |
| `--bogus-flag` added to a command file | `preflight recognises the flag a command passes` |

The last one is the reason the flag test was rewritten. Its first version
checked the script's exit code, and the script exits 0 on an unrecognised
flag — so it approved `--print-dir)"`, shell punctuation and all, and would
have approved anything. It now compares against the flag set parsed out of the
script's own source.

## 5. What was verified about the brief this work started from

| Brief's claim | Checked against | Result |
|---|---|---|
| forwarder exists | the repository | **true** |
| PRs #2561 #2572 #2575 #2593 #2620 | `gh api` per PR | **all real, all merged** |
| merge SHA `f14e7da…` | `gh api` | **real** — the merge commit for #2620 |
| Splunk Cloud round trip, 3 records | the retained specimen manifest | **true**, trial stack, operator-run |
| 89/89 tests | the suite today | **105/105** at `8108f54a` — 89 was the 2026-10-12 figure. Superseded later the same day: `main` now runs **113** |
| repo `Tarshann/strix-platform` | GitHub | **moved to `Strixgov/strix-platform`** 2026-12-08; the redirect resolves |

The brief's own stated blocker — that it could not inspect the current
repository revision — is closed: the repository was attached, cloned, and read.

## 6. Not established

- No forward to a real destination was performed in this work.
- No CrowdStrike tenant has received anything, here or previously.
- Gate J is inherited from the forwarder's suite, not independently
  re-established; two of the brief's adversarial cases have no file that
  obviously owns them.
- The plugin has not been installed into a Claude host and exercised
  end-to-end by a person.

## 7. End-to-end run of the shipped commands (2026-12-15)

Each command body was extracted from the shipped `.md` file and executed
with `${CLAUDE_PLUGIN_ROOT}` substituted, exactly as a host runs it. Not
retyped — retyping would test what was typed, not what ships.

```
$ /siem-preflight
Strix SIEM forwarder — preflight

  package   @strixgov/siem-forwarder 0.1.0
  location  /home/user/strix-platform/packages/strixgov-siem-forwarder
  licence   UNLICENSED (private)
  tests     105/105 pass, 0 fail

  release gates: 3 MET, 11 open
  … (gates and configuration elided — see §2)

$ /siem-dryrun --dialect splunk --evidence 5686 --evidence 69190 --evidence 69191
  VERIFIED         evidence 5686 (cron.evidenceOutboxRetry / allow)  event 243096213e72…
  VERIFIED         evidence 69190 (cron.evidenceOutboxRetry / allow)  event 086721cdad68…
  VERIFIED         evidence 69191 (cron.attestationOutboxRetry / allow)  event d78d6370687f…
  dry run: nothing sent to splunk.
```

Those are the three records from the 2026-10-09 Splunk Cloud specimen,
fetched live from production and re-verified today. No destination was
contacted.

### The defect this run found

The first shipped `/siem-dryrun` passed `--out` and `--report`, and was
refused: `REFUSED: STRIX_SIEM_EXPECTED_TENANT is required for SIEM export
or artifact writing.` The forwarder counts a written file as a disclosure.
It would have failed on first use for every user, and the preflight had
just reported `dryRun: true`. Fixed in three places — the preflight splits
`inertPreview` from `dryRunWritingArtifacts` and gates the latter on
configuration, the command leads with the inert form, and five tests now
cover the split. One older assertion went red on the removed `dryRun` key
and was corrected rather than restored.
