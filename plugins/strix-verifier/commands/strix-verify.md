---
description: Independently verify a Strix governance record (evidence, approval, quorum, receipt, chain, visual, CT, or swarm run) with @strixgov/verifier — Ed25519 + JWKS, no Strix account required.
argument-hint: "<evidenceId> | approval <id> | quorum <decisionId> | receipt <file> | chain <file> | visual <file.svg> | ct inclusion <hash> | swarm <id> [--json] [--proof-base <url>]"
---

# Strix Verifier

Run the open, independent Strix governance verifier and report the verdict.
`@strixgov/verifier` re-derives the canonical signed bytes from the public
proof API + JWKS and checks the Ed25519 signature using only standard
crypto — no account, SDK, or API key. In local and offline modes Strix is not on
the trust path: you reproduce the verdict yourself from public proof + keys.

**Arguments passed by the user:** `$ARGUMENTS`

Run the verifier bundled with this plugin, passing the arguments above as
separate, quoted shell arguments. With no arguments, verify the public sample
record `5686`:

```
"${CLAUDE_PLUGIN_ROOT}/bin/strix-verify" <args>
```

This installs nothing. The network is used only to fetch the proof and the
public keys, and not at all with `--proof` and `--jwks`.

## How to interpret the output

The CLI exit code is authoritative:

- **Exit 0 — `VERIFIED`** (incl. `VERIFIED_PINNED_ONLY` / `VERIFIED_LIVE_ONLY`):
  the record was produced by the holder of the Strix signing key whose public
  half is published at the JWKS URL, and the SHA-256 hash matches. Report it
  as cryptographically verified and surface the key ID, capability, actor, and
  timestamp the CLI printed.
- **Exit 1 — `FAILED`**: the signature is invalid or a hash mismatched. Treat
  this as a real verification failure — state which check failed (signature vs
  hash vs chain) from the output. Do not soften it.
- **Exit 2 — `ERROR`**: the verifier could not reach a verdict (network,
  unknown signing key, malformed input, record not found). This is *cannot
  verify*, not *invalid* — say so explicitly and report the cause. Suggest
  `--proof-base`/`--jwks-base` for a custom deployment, or an offline
  `--proof`/`--jwks` file if the environment has no outbound network.

### If exit 2 looks like a blocked network (egress)

A message such as `Proof API fetch failed: HTTP 403 (...)`,
`JWKS fetch failed: HTTP 403`, or `Network error fetching ...
[ENOTFOUND|ECONNREFUSED|ETIMEDOUT]` means the environment blocked the verifier's
outbound fetch to the proof API — common in a sandbox, CI container, corporate
proxy, or **Claude Code on the web**. State plainly that this is *cannot verify,
not invalid* (the record is unaffected), then surface these options to the user:

1. **Allowlist `www.strixgov.com`** in the environment's network/egress settings
   and re-run. On Claude Code (web) an environment or organization admin sets
   this — it's the user's environment policy, not something Strix controls.
2. **Use the hosted Strix Verify MCP connector**, which runs the same
   Ed25519 + JWKS verification through Strix infrastructure and is *not* subject
   to the container's egress allowlist. A verdict taken only from the connector
   relies on its execution; export the proof + JWKS and verify locally for a
   Strix-independent verdict.
3. **Verify offline** with local files: `--proof proof.json --jwks jwks.json`.
4. For a self-hosted Strix, pass `--proof-base <url>` / `--jwks-base <url>`.

Do **not** tell the user to disable TLS validation or otherwise weaken their
network security to make verification "work."

Subcommands the verifier supports: bare `<evidenceId>`, `approval <id>`,
`quorum <decisionId>`, `receipt <file>`, `chain <file>`, `visual <file.svg>`,
`ct inclusion|consistency`, and `swarm <swarmRunId>`. Re-run with `--json` if
the caller wants the raw machine-readable result.
