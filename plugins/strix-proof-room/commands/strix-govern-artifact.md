---
description: Scan an artifact, diagnose its governance gaps, apply the Strix control, and produce independently verifiable evidence.
argument-hint: <artifact-link | page.html> [--dry-run]
---

# /strix-govern-artifact

The customer sentence this answers:

> *Scan this artifact, diagnose its governance gaps, apply the appropriate Strix
> controls and provide independently verifiable evidence.*

Run the sequence below in order. Do not improvise the order, and do not skip a
step because the previous one looked fine.

## What to do

1. **Get the page onto disk.**
   - A claude.ai artifact link or slug → `read_artifact`, write the HTML to
     `./artifacts/<slug>.html`. **Keep the `version` you were served** — you
     need it to republish.
   - A local path → use it as-is.

2. **Run the whole sequence in one call:**

   ```bash
   node "${CLAUDE_PLUGIN_ROOT}/scripts/govern_artifact.mjs" <page.html> --out <fixed.html>
   ```

   Add `--dry-run` to diagnose without changing anything. Add
   `--bundle-dir ./b` on a machine with no network.

3. **Present the report as-is.** It carries its own diagnosis, remedies,
   `UNCHECKED` line and measurement boundary — **do not restate them in prose,
   and do not summarise the UNCHECKED line away.** Add at most one line on top
   saying whether the artifact is now governed.

4. **Republish only with the user's go-ahead**, and only if the artifact is
   `mine`:

   ```
   publish_files(slug, base_version=<the version you read>, files=[index.html])
   ```

   Ask in a line of its own, naming the artifact. If the version is stale the
   publish is rejected — re-read, re-apply, retry. Never force past a conflict.

## What the outcomes mean

| outcome | what happened | what to say |
|---|---|---|
| `not_a_proof_page` | the page makes no proof claim | there is nothing to govern here — say so and stop |
| `governed_and_evidenced` | control applied (or already present) **and** the tamper run passed | the artifact is governed; the evidence is the page itself |
| `governed_not_evidenced` | the page carries a runnable check, but the tamper run did not pass or did not run | say which, and that it is not evidenced |
| `gap_remains` | a blocking gap this tool will not close mechanically | report the gap and its remedy; do **not** hand-edit the page to clear it |
| `control_failed` | evidence could not be fetched or validated | nothing was written; report why |

## The control, precisely

There is exactly one control this applies to a page: **the page carries its own
proof**, so the verdict is computed where the page is read instead of fetched
from a host that will block it. It is applied *surgically* — the embed and the
remote script are replaced, and every other byte of the customer's page is left
alone. It is not a re-render, and it must never become one.

It applies to a page whose proof is a `<strix-verify>` embed with an evidence id,
when that embed depends on a blocked script or carries no check of its own. A
page with an embed and no evidence id has nothing the control can inline, so the
gap is reported as one that cannot be closed mechanically.

## Hard rules

1. **Never hand-edit a page to improve the report.** If the tool refuses, the
   refusal is the finding.
2. **Never claim evidence that was not produced.** `EVIDENCE not established`
   is a complete and acceptable result. Do not verify the signature another way
   and present it as the same thing — it is a different claim.
3. **Never republish an artifact that is not `mine`.**
4. **On a secret in the page, stop.** It is already published, so it must be
   **rotated**, not merely removed. Do not paste the value anywhere.
5. **Report the `UNCHECKED` line verbatim.** An artifact you could not assess is
   unassessed, never clean.

## What the evidence actually is

The report is this tool's assertion. The evidence is **the page**: anyone can
open it, alter one byte inside `recordCanonicalJson`, reload, and watch the
verdict flip — without trusting Strix, this tool, or you. Each record also
carries its canonical proof URL and an `npx @strixgov/verifier` command, so the
proof outlives the page.

A verified signature means the record is unchanged since it was signed. It does
**not** mean the action the record describes was executed.
