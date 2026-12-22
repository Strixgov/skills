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
writes to (steps below for a Claude artifact). A check written into the page guides honest use, but anyone who can
open the page can bypass it, so never report it as enforcement.

**Claude artifact with shared data?** The control goes in the artifact's database
rules, which the platform applies to every write, from the page or around it:

1. List what the page writes, then ask the user which lists need approval:
   `python3 "${CLAUDE_PLUGIN_ROOT}/scripts/strix_page_control.py" --root .`
2. Read the rules the artifact declares now (its database rules or capability
   declaration) and save them to a file. Declaring rules replaces all of them.
   Never pass `--no-current-rules` unless you read them and there were none.
3. Plan with `--protect <lists> --rules <file>`. Show the user the plan and its
   limits. Add `--apply` once they agree. That writes `strix-db-rules.json` and
   `strix-approvals.js` beside the page and changes nothing live.
4. Load the helper in the page, send each listed write through
   `approvals.request(...)`, and add a screen where approvers see the target, the
   change and the reason as text, then approve or deny. Editors may keep writing
   directly; if the user wants their edits recorded too, send those the same way.
5. Publish to a **copy** first and test it: a Contributor's direct write must be
   refused, and an approved request must apply. If you can call the store at a
   lower role (`asLevel: "interact"`), use that.
6. Going live changes who can edit real records. Get a clear yes for that
   artifact by name, then declare every capability it already has, with the new
   rules. Declare rules only after the page can file requests, or Contributors
   lose the ability to change those records.

Say what it is: enforced for everyone below Editor. Editors and the owner can
write directly and can change the rules, a rule covers a whole list rather than
one field, and the decision records are not signed Strix receipts.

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
