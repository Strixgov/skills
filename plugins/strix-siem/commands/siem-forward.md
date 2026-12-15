---
description: Forward signed Strix evidence to a real SIEM destination. Refuses while a legal gate or the owner hold is open.
argument-hint: "--dialect splunk|crowdstrike --evidence <id> [--ack] [--pin-cert-sha256 <fp>]"
---

**Check first. This command refuses more often than it runs.**

```bash
node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" --json
```

Read `permitted.forwardToRealDestination`:

- `REFUSED` — stop. Name the gate that refused it (an open licence decision,
  or the owner's Clause 1 hold) and its owner. Do not offer a workaround, do
  not suggest setting credentials anyway, and do not run the forwarder.
- `GATED_BY_OPERATOR` — the gates are clear and the decision is a person's.
  Show the user the exact command and let them run it. Transmission to a real
  destination is not something this session performs on its own initiative.

The command, when a person chooses to run it:

```bash
FWD="$(node "${CLAUDE_PLUGIN_ROOT}/scripts/siem_preflight.mjs" --print-dir)"
node "$FWD/bin/strix-siem-forward.mjs" forward $ARGUMENTS --report ./siem-report.json
```

Credentials come from the environment only, never from an argument and never
from this conversation: `SPLUNK_HEC_URL`, `SPLUNK_HEC_TOKEN`,
`SPLUNK_HEC_INDEX`, or `CROWDSTRIKE_HEC_URL`, `CROWDSTRIKE_HEC_TOKEN`. If a
user offers a token in chat, do not accept it and do not echo it back.

HTTP 200 from a HEC endpoint means the collector accepted the bytes. It does
not mean indexed, searchable, retained, or verified. Say "accepted", and use
`/siem-reconcile` to find out what actually landed.
