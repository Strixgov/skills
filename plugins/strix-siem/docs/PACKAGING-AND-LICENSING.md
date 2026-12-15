# Packaging and licensing resolution

## The question the brief raised

> Resolve the current private and UNLICENSED package status before distributing
> any implementation.

## Resolution

**It is resolved by not distributing the implementation.**

`@strixgov/siem-forwarder` stays `"private": true` / `"license": "UNLICENSED"`.
Nothing in this plugin changes that, copies it, or depends on it being changed.

| Artifact | Licence | Distributed? |
|---|---|---|
| `@strixgov/siem-forwarder` | UNLICENSED, private | **No** — unchanged, untouched |
| `strix-siem` plugin (this) | MIT | Yes, once reviewed |

The plugin contains: one discovery script, seven command files, one skill, two
test files, and documentation. It contains no forwarder source. The reuse
matrix records zero lines of transport, schema, signing or verification code.

## Where the forwarder is, and is not (observed 2026-12-15)

| Surface | State | How it was checked |
|---|---|---|
| npm, `@strixgov/siem-forwarder` | **absent** | registry returns 404 / `Not found` |
| public `Strixgov/strix` mirror | **absent** | `raw.githubusercontent.com/.../packages/strixgov-siem-forwarder/package.json` → 404, while `strixgov-verifier`, `tool-gateway` and `strixgov-mcp-proxy` return 200 at the identical path shape; the mirror README links 22 package paths and mentions SIEM zero times |
| this plugin | **not bundled** | zero lines of forwarder source; see the reuse matrix |

The three 200s are the control that makes the 404 a finding rather than an
artifact of a wrong path. This is an observation, not a decision: it is what
C7 being open currently looks like from outside.

## Why this is a real resolution and not a dodge

C7 asks for a licence decision **for every distributed artifact**. Under this
design the forwarder is not a distributed artifact: it is a local dependency
the operator already holds under whatever terms they already hold it. The
plugin is MIT and carries nothing that is not.

This does not close C7 for the forwarder. If the owner later wants the
forwarder on Splunkbase or the CrowdStrike marketplace, C7 is still the gate
standing in front of that, and this plugin neither helps nor hinders it.

## What would reopen the question

Any of these would make the forwarder a distributed artifact again and put C7
back in the plugin's path:

- vendoring `src/` into the plugin;
- adding `@strixgov/siem-forwarder` as an npm dependency of a published package;
- shipping a container or installer that includes it;
- publishing the Splunkbase or CrowdStrike add-on trees from `distribution/`.

None is done, and `tests/test_commands.mjs` plus the reuse matrix are the
standing record of that.
