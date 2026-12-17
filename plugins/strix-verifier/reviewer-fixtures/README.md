# Strix Verifier — reviewer fixtures

Three reproducible examples. No Strix account, credentials, private repository or contact with Strix needed.
Requires Node.js 18+. Fixtures are synthetic (keys minted by `conformance/generate-vectors.mjs`) and contain no real data.

| # | Prompt to Claude | Network | Expected |
|---|---|---|---|
| 1 | "Verify Strix evidence record 5686." | Yes, www.strixgov.com | The verifier's real verdict (not pre-recorded) |
| 2 | "Verify the receipt in reviewer-fixtures/tampered with its jwks.json." | No | TAMPERED, signature and hash invalid, exit 1 |
| 3 | "Verify the receipt in reviewer-fixtures/offline with its jwks.json." | No | VERIFIED, exit 0 |

Run examples 2 and 3 directly: `./run-examples.sh` (prints PASS). Ground truth: `expected-results.json`.

## Limitations
- Checks records Strix published, or receipts you supply with trusted key material. It does not check your own artifacts or other tools' output.
- Example 1 needs outbound HTTPS to www.strixgov.com. Without it the result is exit 2 / UNVERIFIABLE, which means "could not verify", not "invalid".
- Offline verification is only as trustworthy as the JWKS file you supply; obtain it independently.
- Fixture signing keys are test keys, not Strix production keys.

## Source
Plugin path: `plugins/strix-verifier` in https://github.com/Strixgov/skills. Candidate revision: base `ea9b9f43799a54097de8457b2b1a1baaf7d35b49` plus the annotation and fixture changes in this patch. Replace with the resulting commit SHA once the patch is committed.
