---
description: Show the Strix SIEM release gates in full — what is met, what is open, who owns each one, and the standing claim ceiling.
argument-hint: "[path to the forwarder]"
---

```bash
node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" $ARGUMENTS --json --no-tests
```

Render the gates as a table: id, owner, status, requirement. Then quote the
`claimCeiling` and `decision` fields verbatim.

Two rules when you summarise:

- The ceiling is the strongest thing anyone may say. Do not restate it more
  warmly. "Locally demonstrated, plus one bounded real trial stack" is not
  "validated in production".
- A gate at MET covers only what its own text covers. C1 is one real vendor
  round trip; it is not a statement about sustained use, volume, or a second
  vendor.
