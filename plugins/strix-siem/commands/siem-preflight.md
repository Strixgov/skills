---
description: Locate the Strix SIEM forwarder, run its own tests, and report which release gates are open and what is permitted right now.
argument-hint: "[path to the forwarder] [--json]"
---

Run the preflight and report exactly what it returns.

```bash
node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" $ARGUMENTS
```

Read the output, then tell the user:

1. Whether the forwarder was found, and where. Exit 4 means it was not — the
   plugin drives an installation, it does not carry one. Say so plainly and
   stop; do not offer to build a replacement.
2. The forwarder's own test result, as the forwarder's own test command
   reported it. Do not re-run the suite a different way and do not translate
   a pass into a claim about the product.
3. Every open release gate, by id, with its owner. These are the subject.
4. The `permitted` block, unchanged. `REFUSED` means refused — not "needs a
   flag". `GATED_BY_OPERATOR` means a person decides, never this session.

Credential variables are reported by NAME only. If a value ever appears in
the output, that is a defect in the preflight: say so and stop.
