---
description: Preview selected evidence as SIEM events without contacting a destination. Defaults to the inert form, which writes nothing and needs no configuration.
argument-hint: "--dialect splunk|crowdstrike --evidence <id> [--evidence <id>…]"
---

**There are two dry runs and the forwarder treats them differently.** Do not
collapse them.

- **Inert preview** — `--dry-run` with no `--out` and no `--report`. Nothing
  leaves the process and nothing is written. It runs with nothing configured.
- **Artifact-writing dry run** — adds `--out` or `--report`. The forwarder
  counts a written file as a disclosure, so it requires the tenant scope to be
  frozen (`STRIX_SIEM_EXPECTED_TENANT`) and then requires the recipient to be
  authorized against a resolvable destination. That is most of what a real
  forward needs, and it is not a preview.

Check which is available:

```bash
node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" --json --no-tests
```

## The inert preview — start here

```bash
FWD="$(node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" --print-dir)" || { echo "forwarder not found"; exit 4; }
node "$FWD/bin/strix-siem-forward.mjs" forward $ARGUMENTS --dry-run
```

It fetches each record, verifies it, and prints the projected event id — for
example `VERIFIED evidence 5686 (cron.evidenceOutboxRetry / allow) event 2430…`
followed by `dry run: nothing sent`. That line is the honest demonstration:
real record, real signature check, real projection, no destination touched.

## The artifact-writing form

Only when `permitted.dryRunWritingArtifacts` is `GATED_BY_OPERATOR`. If it
reports `REFUSED_UNCONFIGURED`, say which variable is missing and stop — do not
set one to get past it.

```bash
node "$FWD/bin/strix-siem-forward.mjs" forward $ARGUMENTS \
  --dry-run --out ./siem-events.ndjson --report ./siem-report.json
node "$FWD/bin/strix-siem-forward.mjs" reverify ./siem-events.ndjson
```

Re-verifying the written file is a separate check from the projection that
produced it, which is why it is worth running.

## What a dry run proves

The projection and the signatures. **Nothing about a receiver**: no destination
was contacted, nothing was indexed, and no one read anything back. Say
"previewed", never "delivered".
