---
description: Scan a page or artifact for proof that will silently fail to verify, and say exactly how to fix it (read-only).
argument-hint: <page.html> [--json]
---

# /strix-artifact — will this page's proof actually verify where it lands?

A published artifact runs under a content security policy. A script from an
unlisted origin does not load, a `fetch` to an unlisted host does not complete,
and **neither produces an error on the page**. A proof page that depends on
either renders as confident, empty, and wrong — and a human reviewer looking at
it sees nothing amiss.

This command reads the page and reports what will break before you publish it.

## What to do

1. Run the scanner. It is read-only: it never edits, publishes, or fetches.

   ```bash
   node "${CLAUDE_PLUGIN_ROOT}/scripts/artifact_scan.mjs" $ARGUMENTS
   ```

2. Present the report as-is. It carries its own remedies and its measurement
   boundary — **do not restate them in prose.** Add at most a one-line read on
   top saying whether the page is publishable as it stands.

3. If there are blocking findings, offer the fix that matches:

   - `SCRIPT_HOST_BLOCKED` / `RUNTIME_FETCH_BLOCKED` on a Strix proof page →
     re-render it with `/strix-proof-room`, which inlines the signed bytes and
     verifies with WebCrypto in the reader's browser, with no network at view
     time.
   - `REMOTE_VERIFICATION` (a `<strix-verify>` embed fetching its verdict when the page is
     viewed) on a page the customer already wrote → `/strix-govern-artifact`. It inlines the
     signed records into that page, keeps the customer's copy and layout, and checks the
     result in a browser. A page rendered from a manifest is `/strix-proof-room` instead.
   - `RELATIVE_SCRIPT` → no file at that path sits beside the page. Add it and
     publish it with the page, or inline it. When the file is there the finding
     is the advisory `SCRIPT_FILE_NOT_READ`: the scan read the page only, so scan
     or review that script separately.
   - `NODE_BUILTIN_IMPORT` → `@strixgov/verifier` is Node-only (it imports
     `node:crypto`). In a browser, call `crypto.subtle.verify` directly.
   - `UNEARNED_VERDICT` → either run the check in the page or state what was
     not checked. Do not let a static word stand in for a signature.
   - `SECRET_IN_PAGE` / `PRIVATE_SCALAR_IN_PAGE` → **stop.** Publishing the
     artifact publishes the credential. Remove it and rotate it. Do not publish
     and clean up afterwards; a published key is a compromised key.

4. Never "fix" a finding by deleting the claim's evidence or by softening the
   scanner. The page may claim less; it may not claim the same thing with less
   behind it.

## Reading the JSON

With `--json`, read the fields as separate facts. `claims_proof` says the page
presents proof. `check_present` says a check is in its code, which the scanner
reads but does not run. `governed` is true only when all of that holds and nothing
blocks: a page that makes no claim is not governed, and a claim with no check is
blocked with `NO_CHECK_PRESENT`. Verdict words count only in uppercase, so a line
such as "Deadlines not fully verified" is not a claim.

## What this does not tell you

It does not execute the page, fetch anything, or verify a single signature. A
clean scan means nothing in the page will silently fail. Whether the records
themselves verify is answered by opening the page and reading the verdict it
computes for itself — which is the point of rendering it this way.
