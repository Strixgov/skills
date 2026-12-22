---
description: Wrap one call site with Strix governance — rollback-safe, shown before it writes.
argument-hint: "--file <path> --line <n>"
---

# /strix-apply — wrap a call site (rollback-safe)

Apply a `governed_action()` wrap to a single call site. The change is **shown
as a diff and confirmed before anything is written**, the file is **backed up**
first, and a **bypass check** runs after.

## What to do

1. Dry-run first to produce the plan + diff (this writes nothing):

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/strix_apply.py" --root . $ARGUMENTS
   ```

   If the call site is multi-line or ambiguous, the script refuses to
   auto-wrap. In that case, wrap it by hand (see the patterns in the README's
   "Manual wrap" section) and keep the candidate at WRAPPABLE. Do not force it.

2. Show the user the diff and ask for explicit confirmation. Confirm that the
   `payload={}` placeholder will be filled with **non-secret** request params
   only.

3. On confirmation, apply it:

   ```bash
   python3 "${CLAUDE_PLUGIN_ROOT}/scripts/strix_apply.py" --root . $ARGUMENTS --apply
   ```

   Report the **bypass check** result. If ungoverned sibling calls to the same
   capability remain, the capability is NOT yet ENFORCED — wrap those too.

4. Tell the user how to undo: `/strix-apply --file <f> --line <n> --rollback`
   restores the file from its `.strix-bak` backup.

5. Then point them to `/strix-test` to exercise the wrap.

## Exit codes

`strix_apply.py` answers three different ways. A refusal is not an error.

| Exit | Meaning | What to do |
|---|---|---|
| `0` | Wrappable. Dry-run plan shown, or `--apply` wrote it, or `--rollback` restored it. | Review the diff, then `--apply`. |
| `1` | The site was found and auto-wrapping was **declined** — the reason is printed (multi-line call, enclosing function not `async`, ambiguous assignment, or a script that runs in the browser). The site stays `WRAPPABLE`. | Wrap it by hand under review, except in browser code (below). |
| `2` | Nothing to act on, or the request could not be resolved safely: no action point in the file, the named line is not one and the file holds several, or `--rollback` found no backup. | Re-run `/strix-scan` for current line numbers. |

If you script against this, `1` and `2` mean different things. `1` is "I see it,
you handle it." `2` is "I cannot act on what you named." Collapsing them hides a
declined wrap behind a lookup failure.

### Browser code

A script that a page loads is never wrapped. The helper is server code, and its
import stops a classic script from loading. Do not hand-wrap it with the helper.
Put the control on the server, or in the access rules of the store the page
writes to. A check written into the page guides honest use, but anyone who can
open the page can bypass it, so never report it as enforcement.

The check reads `<script src>` tags and relative imports in the project. It cannot
see scripts added at run time or pages a framework generates, so ask where the
file runs if you are not sure.

### Targeting

The exact `--line` wins. If it misses, the fallback is deliberately narrow: it
resolves only when the file holds exactly ONE action point — the line shifted
under an edit and there is no ambiguity — and it says so before planning. With
several action points and no exact match it refuses (exit `2`) and names the
available lines, rather than guessing a site you did not ask for.

## Guardrails

- Never write without showing the diff and getting confirmation first.
- Never wrap a call in a test path.
- Never put secrets (API keys, tokens, card numbers) into the `payload`.
- The wrap does not run the action — the user runs it in their own staging.
