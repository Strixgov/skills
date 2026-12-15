---
description: Choose which signed Strix evidence records to forward, and show what each one is, without transmitting anything.
argument-hint: "<evidence id> [more ids…]"
---

Selection only. This command sends nothing anywhere.

For each id the user names, fetch the public proof record and show the
capability, the actor, the outcome and the evidence hash, so the user can see
what they are about to hand to a receiver:

```bash
for id in $ARGUMENTS; do
  curl -sS "https://www.strixgov.com/api/public/proof/$id" | head -c 2000; echo
done
```

Then say, for each record, whether its payload could carry client data. A
Strix evidence row carries `metadata` that may include the original request
payload. A SIEM copy is searchable by anyone who can search that index.
**Name that before a forward is ever discussed**, not after.

Do not provision a sandbox credential to make this work. Do not fall back to
an authenticated endpoint. If a record is not publicly resolvable, say so.
