# Reuse and compatibility matrix

The instruction was: do not implement another SIEM transport, evidence schema,
signing system or verification engine. This records, per concern, what this
plugin reuses and what it adds.

| Concern | Owner | This plugin |
|---|---|---|
| SIEM transport | forwarder `src/transport.mjs` | **reuses** — invokes the CLI |
| Event schema | forwarder `src/event.mjs` | **reuses** — never constructs an event |
| OCSF projection | forwarder `src/ocsf-projection.mjs` | **reuses** |
| Signing | Strix platform (SE v1) | **reuses** — signs nothing |
| Verification | forwarder `reverify`, `@strixgov/verifier` | **reuses** — verifies nothing itself |
| Recipient authorisation | forwarder `src/recipient-authorization.mjs` | **reuses** |
| Credential custody | environment variables, forwarder-read | **reuses** — reads names, never values |
| Release gates | forwarder `distribution/release-gates.json` | **reads** — derives refusals from it |
| Discovery of the install | — | **adds** `siem_preflight.mjs` |
| Refusal derivation | — | **adds** — maps open gates to permitted actions |
| Operator-facing commands | — | **adds** **seven** command files and one skill |

Lines of transport, schema, signing or verification code in this plugin: **zero.**
`tests/test_commands.mjs` holds that boundary by asserting every forwarder
subcommand a command invokes is one the forwarder's own CLI documents.

## Host compatibility

| Host | Works | Why |
|---|---|---|
| Claude Code (CLI) | **yes** | runs local commands; the forwarder is on the same disk |
| Claude Desktop | **yes, with a local forwarder checkout** | same |
| Browser Claude / artifacts | **no** | a page cannot execute a local CLI, hold a HEC token, or pin a certificate. An artifact may *display* a reconciliation report; it may not perform a forward. |

That last row is not a packaging gap to close later. A browser page holding a
HEC token would be a credential in client code, which the mission brief forbids
outright.
