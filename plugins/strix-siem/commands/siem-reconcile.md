---
description: Read back what the receiver actually indexed and compare it to what was sent, record by record.
argument-hint: "--report ./siem-report.json (--from-splunk | --retrieved-file <export>)"
---

Acceptance and indexing are different facts, and this is the command that
tells them apart.

```bash
FWD="$(node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" --print-dir)"
node "$FWD/bin/strix-siem-forward.mjs" verify-delivery $ARGUMENTS
```

Report per record, not in aggregate:

- `MATCHED_AND_VERIFIED` — the receiver returned this record and its
  signature still verifies out of the receiver's own copy.
- anything else — name it. A missing record is missing; do not average it
  away against the ones that matched.

Exit 6 means a non-verified or mismatched event. That is the interesting
outcome, not a failure to hide: it means the copy in the SIEM is not the
record Strix signed, and an analyst searching that index would be reading
something Strix does not stand behind.

Three out of three matching on one trial stack is three out of three on one
trial stack. It is not a production integration.
