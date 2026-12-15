# ADR-001 — The SIEM plugin drives the forwarder; it bundles none of it

**Status:** accepted · **Date:** 2026-12-15 · **Scope:** `strix-siem` 0.1.0

## Context

A SIEM forwarder for Strix signed evidence already exists:
`@strixgov/siem-forwarder`, in the platform monorepo, 105/105 tests green at the revision read (113 on `main` as at 2026-12-15), with
one real Splunk Cloud round trip retained as a specimen. The task was to expose
it through the Claude plugin ecosystem.

Two facts constrain every option:

1. The package is `"private": true` and `"license": "UNLICENSED"`. Gate C7 —
   the licence decision — is open and owned by *Owner + Counsel*.
2. Gate C14, the owner's Clause 1 hold, is open. Eleven of fourteen common
   gates are open in total.

## Decision

The plugin **locates and invokes** an installation of the forwarder that the
operator already has. It carries no transport, no event schema, no signer and
no verifier.

It adds exactly three things the forwarder does not have: discovery of the
install, a derivation from the open gates to what is permitted right now, and
operator-facing commands plus a skill that keep the four facts — accepted,
indexed, verified, executed — apart in whatever gets said about a run.

## Alternatives rejected

**Vendor the forwarder into the plugin.** Rejected on C7 alone. Copying an
UNLICENSED package into an MIT plugin and publishing it is the redistribution
the open licence gate exists to prevent. The copy would also drift from the
package that holds the gates.

**Reimplement a thin forwarder "just for Claude".** This is what the pasted
brief disposed of as NO-GO, and the brief is right. A second transport means a
second event schema, a second verification path, and two implementations that
can disagree about whether a record arrived intact. The one thing worse than no
SIEM integration is two that disagree.

**Call a hosted Strix endpoint and let the server forward.** No such endpoint
exists. `GET /api/v1/evidence` is pull-only, and `since`, `cursor` and
`capabilityId` are accepted and ignored. Building the push side is a platform
change, not a plugin.

## Consequences

- The plugin is useless without a forwarder checkout, and says so with exit 4
  rather than degrading into something that looks like it worked.
- It works in Claude Code and Claude Desktop. It does **not** work in a browser
  artifact, and that is permanent: a page cannot hold a HEC token or pin a
  certificate, and putting one there is forbidden outright.
- When a gate closes in the forwarder, the plugin's answer changes with no edit
  here, because the refusals are derived from the gates file rather than
  hardcoded.
- Publishing this plugin does not publish the forwarder. C7 stays the
  forwarder's gate and is untouched by anything in this repository.
