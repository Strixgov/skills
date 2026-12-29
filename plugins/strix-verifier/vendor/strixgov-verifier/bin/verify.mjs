#!/usr/bin/env node

/**
 * @strixgov/verifier CLI
 *
 * Independent verification of Strix governance evidence records.
 * Uses only standard Ed25519 + SHA-256 — no Strix SDK required.
 *
 * Usage:
 *   npx @strixgov/verifier <evidenceId>
 *   npx @strixgov/verifier 42
 *   npx @strixgov/verifier 42 --proof-base https://your-deployment.example.com --jwks-base https://your-deployment.example.com
 *
 * Exit codes:
 *   0 = VERIFIED
 *   1 = FAILED (signature invalid or hash mismatch)
 *   2 = ERROR (network, key not found, etc.)
 */

import fs from "node:fs/promises";
import {
  verify,
  verifyApprovalArtifact,
  verifyApprovalQuorum,
  verifyWithAttestations,
  verifyReceipt,
  verifyReceiptChain,
  verifyReceiptApprovals,
  verifyReceiptWitness,
  verifyDatabaseChanges,
  verifyVisual,
  verifyCtInclusion,
  verifyCtConsistency,
  verifySwarm,
  verifyLoop,
  verifyTrustMark,
  exportOfflineBundle,
} from "../src/index.mjs";
import { verifyPhysicalApproval } from "../src/physical-approval.mjs";

/**
 * Read a text file with explicit BOM detection.
 *
 * PowerShell's `>` redirect on Windows writes files as UTF-16 LE with a
 * BOM (FF FE). Node's `fs.readFile(p, "utf8")` returns the raw bytes
 * re-interpreted as UTF-8, so a JWKS that came out of `npx strix-gateway
 * keys jwks > file.json` parses as `￾{...` and JSON.parse blows up with
 * `Unexpected token '�'`. That error tells a CLI user nothing; the fix
 * names the encoding and the one-line PowerShell repair.
 *
 * - UTF-8 BOM (EF BB BF): silently stripped (matches browser JSON behavior).
 * - UTF-16 LE BOM (FF FE) / UTF-16 BE BOM (FE FF): throw with the fix.
 * - UTF-32 BOMs: same family of fix, called out separately.
 *
 * @param {string} filePath
 * @returns {Promise<string>}
 */
async function readTextFileNoBom(filePath) {
  const buf = await fs.readFile(filePath);
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    throw new Error(
      `${filePath}: file is UTF-16 LE BOM-encoded (PowerShell '>' default on Windows). ` +
        `Re-export the file as UTF-8 without BOM:\n` +
        `  PowerShell 7+:  <cmd> | Out-File -Encoding utf8NoBOM ${filePath}\n` +
        `  PowerShell 5.1: <cmd> | Out-File -Encoding ascii ${filePath}\n` +
        `Or write it from cmd.exe instead of PowerShell.`,
    );
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    throw new Error(
      `${filePath}: file is UTF-16 BE BOM-encoded. Re-export as UTF-8 without BOM ` +
        `(see https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/out-file).`,
    );
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xff && buf[1] === 0xfe && buf[2] === 0x00 && buf[3] === 0x00) ||
      (buf[0] === 0x00 && buf[1] === 0x00 && buf[2] === 0xfe && buf[3] === 0xff))
  ) {
    throw new Error(
      `${filePath}: file is UTF-32 BOM-encoded. Re-export as UTF-8 without BOM.`,
    );
  }
  let text = buf.toString("utf8");
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  return text;
}

async function readJsonFile(filePath) {
  return JSON.parse(await readTextFileNoBom(filePath));
}

async function readJsonLines(filePath) {
  return (await readTextFileNoBom(filePath)).split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
}

/** The value after `flag`, or null when it is absent. A flag with no value is an error, never a skipped check. */
function optionValue(list, flag) {
  const at = list.indexOf(flag);
  if (at === -1) return null;
  const value = list[at + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
  return value;
}

function printWitness(w) {
  console.log();
  console.log(`  Second copy:       ${w.ok ? "matches" : "DOES NOT MATCH"} (${w.matched} receipts)`);
  if (w.before) console.log(`    ${w.before} earlier receipts are older than the second copy and were not compared`);
  for (const id of w.missing) console.log(`    ✗ ${id}  receipt is missing or changed`);
  for (const id of w.unwitnessed) console.log(`    ✗ ${id}  not in the second copy`);
  if (w.outOfOrder) console.log("    ✗ the two are in a different order");
}

function parseChangesArgs(rest) {
  const out = { file: rest[0], logins: [], json: false };
  if (!out.file || out.file.startsWith("--")) throw new Error("Usage: strix-verify changes <changes.jsonl> --receipts <receipts.jsonl> --jwks <path>");
  for (let i = 1; i < rest.length; i++) {
    const flag = rest[i];
    if (flag === "--json") { out.json = true; continue; }
    if (!["--receipts", "--jwks", "--other-login", "--max-age"].includes(flag)) throw new Error(`unknown option '${flag}'`);
    const value = optionValue(rest.slice(i), flag);
    i++;
    if (flag === "--other-login") out.logins.push(value);
    else if (flag === "--max-age") {
      if (!/^\d+$/.test(value)) throw new Error("--max-age needs a whole number of seconds");
      out.maxAgeMs = Number(value) * 1000;
    } else out[flag.slice(2)] = value;
  }
  if (!out.receipts || !out.jwks) throw new Error("--receipts and --jwks are both needed");
  return out;
}

function printChanges(r) {
  console.log();
  console.log("@strixgov/verifier — Database changes against receipts");
  console.log("─".repeat(56));
  console.log(`  Transactions:      ${r.transactions.length + r.otherLogins.reduce((n, l) => n + l.transactions, 0)}`);
  console.log(`  With a receipt:    ${r.matched}`);
  console.log(`  WITHOUT a receipt: ${r.transactions.length - r.matched}`);
  if (!r.chainValid) console.log("  ✗ The receipt chain itself is broken. Run: strix-verify chain");
  for (const t of r.transactions) {
    if (t.status === "MATCHED") continue;
    const what = t.changes.map((c) => `${c.operation} ${c.table}${c.rows === null ? "" : ` (${c.rows} row${c.rows === 1 ? "" : "s"})`}`).join(", ");
    console.log(`    ✗ ${t.at}  ${t.login}  ${what}  ${t.reason}${t.receiptId ? ` ${t.receiptId}` : ""}`);
  }
  for (const l of r.otherLogins) console.log(`  Not checked:       ${l.transactions} by '${l.login}' (you listed it with --other-login)`);
  if (r.allowedWithoutChange) console.log(`  Note: ${r.allowedWithoutChange} allowed write${r.allowedWithoutChange === 1 ? "" : "s"} left no change in these tables`);
  console.log();
}

// ─── Signed approvals (chain --approvals) ─────────────────────────────────────

/** Returns null when no approval option was given. Throws on a missing or bad value: a typo must not skip the check. */
function parseApprovalArgs(rest) {
  const out = { file: null, keys: [], requireFor: [], maxAgeMs: undefined };
  let used = false;
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    if (!["--approvals", "--approver-key", "--require-approval", "--approval-max-age"].includes(flag)) continue;
    used = true;
    const value = rest[++i];
    if (value === undefined || value.startsWith("--")) throw new Error(`${flag} needs a value`);
    if (flag === "--approvals") out.file = value;
    else if (flag === "--approver-key") {
      const at = value.indexOf("=");
      out.keys.push(at === -1 ? { publicKey: value } : { label: value.slice(0, at), publicKey: value.slice(at + 1) });
    } else if (flag === "--require-approval") out.requireFor.push(...value.split(",").map((s) => s.trim()));
    else {
      if (!/^\d+$/.test(value)) throw new Error("--approval-max-age needs a whole number of seconds");
      out.maxAgeMs = Number(value) * 1000;
    }
  }
  if (!used) return null;
  if (out.file && out.keys.length === 0) {
    throw new Error("--approvals needs at least one --approver-key. Get it from the approver, not from the gateway's files.");
  }
  return out;
}

function printApprovals(a) {
  console.log();
  console.log(`  Signed approvals:  ${a.approved}/${a.checked} calls that needed one`);
  for (const r of a.receipts) {
    const who = r.approver ? `${r.approver.label ?? "approver"} [key ${r.approver.kid.slice(0, 8)}] at ${r.decidedAt}` : r.reason;
    console.log(`    ${r.status === "APPROVED" ? "✓" : "✗"} ${r.receiptId} ${r.capabilityId}  ${r.status}  ${who}`);
  }
  for (const u of a.unmatched) console.log(`    ✗ approval for ${u.receiptId}: ${u.reason}`);
}

// ─── Argument Parsing ─────────────────────────────────────────────────────────

const args = process.argv.slice(2);

if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  console.log(`
@strixgov/verifier — Independent governance evidence + approval verification

Usage:
  strix-verify <evidenceId> [options]
  strix-verify approval <artifactId> [options]
  strix-verify quorum <decisionId> [options]
  strix-verify receipt <path-to-receipt.json> [--jwks <path>]
  strix-verify chain <path-to-receipts.jsonl> [--jwks <path>]
      [--approvals <signed-approvals.jsonl> --approver-key <[name=]publicKey>]...
      [--require-approval <HIGH,CRITICAL>] [--approval-max-age <seconds>]
      [--witness <second-copy.jsonl>]
  strix-verify changes <changes.jsonl> --receipts <receipts.jsonl> --jwks <path>
      [--other-login <name>]... [--max-age <seconds>] [--json]
  strix-verify visual <path-to-svg> [--jwks <path>] [--live-jwks-url <url>]
  strix-verify ct inclusion <evidenceHash> [--ct-base <url>] [--proof <file>]
  strix-verify ct consistency <sth1.json> <sth2.json> [--ct-base <url>] [--proof <file>]
  strix-verify swarm <swarmRunId> [--base <url>] [--proof <file>] [--json]
  strix-verify loop <loopId> [--base <url>] [--proof <file>] [--jwks <path>] [--json]
  strix-verify trustmark <grantId> [--proof-base <url>] [--jwks-base <url>] [--revocations <url>] [--json]
  strix-verify disclosure <bundle.json> [--jwks <path>] [--json]
  strix-verify agent-session <bundle.json> [--jwks <path>] [--json]
  strix-verify physical-approval --proof <bundle.json> [--json]   (bundle: tenant-authenticated proof endpoint)
  strix-verify physical-approval <requestId> [--base <url>] [--json]   (public projection is REDACTED — reports lifecycle only)
  strix-verify proof export <evidenceId> [-o <path>] [--proof-base <url>] [--json]

Options:
  --proof-base <url>      Base URL for proof API (default: https://www.strixgov.com)
  --jwks-base <url>       Base URL for JWKS endpoint (default: https://www.strixgov.com)
  --verify-base <url>     Base URL for Console verify endpoint (defaults to --jwks-base)
  --include-attestations  Fetch + verify linked attestations (E1.5; v1.3.0+)
  --asserted-signing-time <RFC3339>  A caller-asserted signing time. Unauthenticated: it can only make a
                          verdict stricter and never establishes key standing for a bounded key.
  --require-key-standing  Report UNVERIFIABLE unless the JWKS establishes the signing key's standing
  --json                  Output raw JSON instead of formatted text
  --help, -h              Show this help

Examples:
  strix-verify 1
  strix-verify 42 --json
  strix-verify 42 --include-attestations
  strix-verify approval <artifactId>
  strix-verify quorum <decisionId>
  strix-verify proof export 42 -o bundle.json

What evidence verification does:
  1. Fetches the evidence record from the proof API
  2. Fetches the signing public key from the JWKS endpoint
  3. Reconstructs the canonical 13-field signed payload
  4. Verifies the Ed25519 signature
  5. Verifies the SHA-256 evidence hash
  6. Reports pass/fail with cryptographic details

What proof export does (NOT verification — a separate step by design):
  1. Fetches the offline proof bundle from the public producer route
  2. Writes it to disk (default: evidence_v1_<id>.bundle.json, or --json to
     print to stdout instead)
  3. Prints the follow-up command to actually verify it offline
  A 501 (trust-anchor prerequisites not installed on this deployment) or a
  404/422 response is forwarded with its real structured reason — never a
  fabricated bundle.

What approval verification does (Phase 3):
  1. Fetches a signed approval artifact (or all artifacts for a decision)
  2. Reconstructs the canonical 9-field approval payload
  3. Verifies the Ed25519 signature against the public JWKS
  4. Verifies the SHA-256 canonical hash
  5. For quorum mode: checks chain continuity + quorum satisfaction

No Strix account, SDK, or API key required.
`);
  process.exit(0);
}

// Visual Artifacts v1 — verify an SVG produced by the @strixgov/render renderer.
// Mirror of apps/strix-verify-web (same gates, same outcome vocabulary).
if (args[0] === "visual") {
  const filePath = args[1];
  if (!filePath) {
    console.error("Missing path. Usage: strix-verify visual <path-to-svg> [--jwks <path>] [--live-jwks-url <url>] [--json]");
    process.exit(2);
  }
  let pinnedJwksPath = null;
  let liveJwksUrl = null;
  let jsonOut = false;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--jwks" && args[i + 1]) pinnedJwksPath = args[++i];
    else if (args[i] === "--live-jwks-url" && args[i + 1]) liveJwksUrl = args[++i];
    else if (args[i] === "--json") jsonOut = true;
  }
  try {
    const svg = await fs.readFile(filePath, "utf8");
    const opts = {};
    if (pinnedJwksPath) {
      const parsed = await readJsonFile(pinnedJwksPath);
      opts.pinnedJwks = "keys" in parsed ? parsed : { keys: [parsed] };
    }
    if (liveJwksUrl) opts.liveJwksUrl = liveJwksUrl;
    const result = await verifyVisual(svg, opts);
    if (jsonOut) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — Visual Artifacts v1`);
      console.log("─".repeat(56));
      console.log(`  File:              ${filePath}`);
      console.log(`  Visual kind:       ${result.meta.visualKind ?? "—"}`);
      console.log(`  Render version:    ${result.meta.renderVersion ?? "—"}`);
      console.log(`  Signing kid:       ${result.meta.signingKeyId ?? "—"}`);
      console.log(`  Canonical hash:    ${result.canonical.embeddedHash ?? "—"}`);
      console.log(`  Self-consistent:   ${result.canonical.match === true ? "yes" : result.canonical.match === false ? "NO" : "—"}`);
      console.log(`  Pinned:            ${result.pinned.jwkPresent ? (result.pinned.ok ? "VERIFIED" : "FAILED") : "(no kid match)"}${result.pinned.error ? "  · " + result.pinned.error : ""}`);
      console.log(`  Live:              ${result.live.fetched ? (result.live.jwkPresent ? (result.live.ok ? "VERIFIED" : "FAILED") : "(no kid match)") : "(not fetched)"}${result.live.error ? "  · " + result.live.error : ""}`);
      console.log(`  Drift:             ${result.drift.state}`);
      console.log(`  Status:            ${result.verificationStatus}`);
      console.log(`  Reason:            ${result.verificationReason}`);
      console.log();
    }
    const exitCode = ["VERIFIED", "VERIFIED_PINNED_ONLY", "VERIFIED_LIVE_ONLY"].includes(result.verificationStatus) ? 0 : 1;
    process.exit(exitCode);
  } catch (err) {
    console.error(`strix-verify visual: ${err.message}`);
    process.exit(2);
  }
}

// Strix-CT v1 — inclusion + consistency proof verification.
// Standalone (sequencer endpoint, not the proof API). Per
// docs/architecture/strix-ct-v1.md.
if (args[0] === "ct") {
  const sub = args[1];
  let ctBase = null;
  let proofPath = null;
  let jsonOut = false;
  // Collect non-flag positional args
  const positional = [];
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--ct-base" && args[i + 1]) ctBase = args[++i];
    else if (args[i] === "--proof" && args[i + 1]) proofPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }

  try {
    if (sub === "inclusion") {
      const evidenceHash = positional[0];
      if (!evidenceHash) {
        console.error("Missing evidenceHash. Usage: strix-verify ct inclusion <evidenceHash> [--ct-base <url>] [--proof <file>] [--json]");
        process.exit(2);
      }
      const opts = {};
      if (ctBase) opts.ctBase = ctBase;
      if (proofPath) {
        opts.proof = JSON.parse(await fs.readFile(proofPath, "utf8"));
      }
      const r = await verifyCtInclusion(evidenceHash, opts);
      if (jsonOut) {
        console.log(JSON.stringify(r, null, 2));
      } else {
        console.log();
        console.log(`@strixgov/verifier — Strix-CT v1 inclusion`);
        console.log("─".repeat(56));
        console.log(`  Evidence hash:     ${r.evidenceHash}`);
        console.log(`  Leaf index:        ${r.leafIndex ?? "—"}`);
        console.log(`  Tree size:         ${r.treeSize ?? "—"}`);
        console.log(`  Root hash:         ${r.rootHash ?? "—"}`);
        console.log(`  Status:            ${r.verificationStatus}`);
        if (r.error) console.log(`  Error:             ${r.error}`);
        console.log();
      }
      if (r.error) process.exit(2);
      process.exit(r.verificationStatus === "VERIFIED" ? 0 : 1);
    }

    if (sub === "consistency") {
      const path1 = positional[0];
      const path2 = positional[1];
      if (!path1 || !path2) {
        console.error("Missing STH paths. Usage: strix-verify ct consistency <sth1.json> <sth2.json> [--ct-base <url>] [--proof <file>] [--json]");
        process.exit(2);
      }
      const [sth1Raw, sth2Raw] = await Promise.all([fs.readFile(path1, "utf8"), fs.readFile(path2, "utf8")]);
      const sth1 = JSON.parse(sth1Raw);
      const sth2 = JSON.parse(sth2Raw);
      const opts = {};
      if (ctBase) opts.ctBase = ctBase;
      if (proofPath) opts.proof = JSON.parse(await fs.readFile(proofPath, "utf8"));
      const r = await verifyCtConsistency(sth1, sth2, opts);
      if (jsonOut) {
        console.log(JSON.stringify(r, null, 2));
      } else {
        console.log();
        console.log(`@strixgov/verifier — Strix-CT v1 consistency`);
        console.log("─".repeat(56));
        console.log(`  First tree size:   ${r.firstTreeSize}`);
        console.log(`  Second tree size:  ${r.secondTreeSize}`);
        console.log(`  Status:            ${r.verificationStatus}`);
        if (r.error) console.log(`  Error:             ${r.error}`);
        console.log();
      }
      if (r.error) process.exit(2);
      process.exit(r.verificationStatus === "VERIFIED" ? 0 : 1);
    }

    console.error(`Unknown ct subcommand: ${sub}. Expected 'inclusion' or 'consistency'.`);
    process.exit(2);
  } catch (err) {
    console.error(`strix-verify ct: ${err.message}`);
    process.exit(2);
  }
}

// Agent Swarm v1 — independent delegation-graph verification.
// Fetches GET /api/public/proof/swarm/<id> and re-derives the verdict with the
// verifier's own SCJ + Ed25519 + attenuation algebra. Per
// docs/architecture/agent-swarm-v1.md.
if (args[0] === "swarm") {
  let base = null;
  let proofPath = null;
  let jsonOut = false;
  const positional = [];
  for (let i = 1; i < args.length; i++) {
    if (args[i] === "--base" && args[i + 1]) base = args[++i];
    else if (args[i] === "--proof" && args[i + 1]) proofPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }

  try {
    const swarmRunId = positional[0];
    if (!swarmRunId) {
      console.error(
        "Missing swarmRunId. Usage: strix-verify swarm <swarmRunId> [--base <url>] [--proof <file>] [--json]",
      );
      process.exit(2);
    }
    const opts = {};
    if (base) opts.base = base;
    if (proofPath) opts.proof = JSON.parse(await fs.readFile(proofPath, "utf8"));

    const r = await verifySwarm(swarmRunId, opts);

    if (jsonOut) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — Agent Swarm v1`);
      console.log("─".repeat(56));
      console.log(`  Swarm run:         ${r.swarmRunId ?? swarmRunId}`);
      console.log(`  Rooted (SW-1):     ${r.rooted ?? "—"}`);
      if (r.counts) {
        console.log(`  Delegations:       ${r.counts.edges}`);
        console.log(`  Governed actions:  ${r.counts.actions}`);
      }
      console.log(`  Status:            ${r.verificationStatus}`);
      if (r.reason) console.log(`  Reason:            ${r.reason}`);
      if (r.agreesWithServer !== null && r.agreesWithServer !== undefined) {
        console.log(`  Agrees w/ server:  ${r.agreesWithServer}`);
      }
      if (Array.isArray(r.actions) && r.actions.length > 0) {
        console.log("  Actions:");
        for (const a of r.actions) {
          console.log(`    - ${a.executingAgentId} → ${a.status} (${a.reason})`);
        }
      }
      if (r.error) console.log(`  Error:             ${r.error}`);
      console.log();
    }
    if (r.error || r.verificationStatus === "ERROR") process.exit(2);
    process.exit(r.verificationStatus === "VERIFIED" ? 0 : 1);
  } catch (err) {
    console.error(`strix-verify swarm: ${err.message}`);
    process.exit(2);
  }
}

// Physical Approval Bridge v1 — re-derives the verdict with this package's
// own canonicalization + Ed25519 (src/physical-approval.mjs; zero shared
// code with the producer) from a --proof bundle file, fully offline. The
// bundle comes from the TENANT-AUTHENTICATED endpoint
// GET /api/v1/physical-approval/requests/<requestId>/proof — the PUBLIC
// projection is REDACTED BY CONSTRUCTION (its signed bytes would expose
// tenant/approver/actor/device identifiers), so fetching a requestId from
// the public surface reports lifecycle facts + the server-derived status
// and then says exactly what to do next, rather than pretending to verify.
// Honest boundary printed on every verdict: signature + binding only —
// never approver presence, never execution; a missing device key caps at
// UNVERIFIABLE, never INVALID.
if (args[0] === "physical-approval") {
  let base = "https://www.strixgov.com";
  let proofPath = null;
  let jsonOut = false;
  const positional = [];
  for (let i = 1; i < args.length; i++) {
    if (args[i] === "--base" && args[i + 1]) base = args[++i];
    else if (args[i] === "--proof" && args[i + 1]) proofPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }

  try {
    const requestId = positional[0];
    if (!requestId && !proofPath) {
      console.error(
        "Missing requestId. Usage: strix-verify physical-approval <requestId> [--base <url>] [--proof <file>] [--json]",
      );
      process.exit(2);
    }

    let projection;
    if (proofPath) {
      projection = JSON.parse(await readTextFileNoBom(proofPath));
    } else {
      const url = `${base.replace(/\/$/, "")}/api/public/proof/physical-approval/${encodeURIComponent(requestId)}`;
      const res = await fetch(url, { headers: { accept: "application/json" } });
      if (!res.ok) {
        console.error(`strix-verify physical-approval: ${url} answered ${res.status}`);
        process.exit(2);
      }
      projection = await res.json();
    }

    // A redacted public projection carries NO signed bytes — that is its
    // contract, not a defect. Say so and point at the authenticated bundle
    // instead of failing the parse into a misleading INVALID.
    if (!projection?.request?.canonicalBytes) {
      const out = {
        requestId: requestId ?? projection?.requestId ?? null,
        verificationStatus: "REDACTED_PROJECTION",
        lifecycleState: projection?.lifecycle?.state ?? null,
        serverDerivedStatus: projection?.verification?.status ?? null,
        assurance: projection?.assurance ?? null,
        detail:
          "The public projection is redacted by construction (no signed bytes, no key material). " +
          "Obtain the tenant-authenticated bundle from GET /api/v1/physical-approval/requests/<requestId>/proof " +
          "and re-run: strix-verify physical-approval --proof <bundle.json>",
      };
      if (jsonOut) console.log(JSON.stringify(out, null, 2));
      else {
        console.log();
        console.log(`@strixgov/verifier — Physical Approval Bridge v1`);
        console.log("─".repeat(56));
        console.log(`  Request:           ${out.requestId}`);
        console.log(`  Lifecycle state:   ${out.lifecycleState}`);
        console.log(`  Server-derived:    ${out.serverDerivedStatus} (server statement — NOT independently checked here)`);
        if (out.assurance) {
          console.log(`  Channel:           ${out.assurance.approvalChannel} / ${out.assurance.deviceAssurance}`);
          console.log(`  Hardware-backed:   ${out.assurance.hardwareBacked}   Human presence proven: ${out.assurance.humanPresenceProven}`);
        }
        console.log(`  Status:            REDACTED PROJECTION (nothing verifiable on this surface)`);
        console.log();
        console.log(`  ${out.detail}`);
        console.log();
      }
      process.exit(1);
    }

    const request = JSON.parse(projection.request.canonicalBytes);
    const responseBlock = projection?.response ?? null;
    if (!responseBlock) {
      const out = {
        requestId: requestId ?? projection?.requestId ?? null,
        verificationStatus: "UNRESOLVED",
        reason: "no device response has resolved this request yet",
        lifecycleState: projection?.lifecycle?.state ?? null,
      };
      if (jsonOut) console.log(JSON.stringify(out, null, 2));
      else {
        console.log();
        console.log(`@strixgov/verifier — Physical Approval Bridge v1`);
        console.log("─".repeat(56));
        console.log(`  Request:           ${out.requestId}`);
        console.log(`  Lifecycle state:   ${out.lifecycleState}`);
        console.log(`  Status:            UNRESOLVED (nothing to verify yet)`);
        console.log();
      }
      process.exit(1);
    }

    const payload = JSON.parse(responseBlock.canonicalPayloadBytes ?? "null");
    const r = verifyPhysicalApproval(
      {
        request,
        response: { ...payload, signature: responseBlock.signature },
        deviceKeyJwk: responseBlock.deviceKey ?? null,
      },
      {
        expectedFingerprint: projection?.request?.confirmationFingerprint,
      },
    );

    // Agreement with the server's own derived block — reported, never trusted.
    const serverStatus = projection?.verification?.status ?? null;
    const agreesWithServer = serverStatus === null ? null : serverStatus === r.verdict;

    if (jsonOut) {
      console.log(JSON.stringify({ requestId: requestId ?? projection?.requestId, ...r, serverStatus, agreesWithServer }, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — Physical Approval Bridge v1`);
      console.log("─".repeat(56));
      console.log(`  Request:           ${requestId ?? projection?.requestId}`);
      console.log(`  Request hash:      ${r.requestHash ?? "—"}`);
      console.log(`  Fingerprint:       ${r.fingerprint ?? "—"}`);
      console.log(`  Device decision:   ${r.decision ?? "—"}`);
      console.log(`  Status:            ${r.verdict}`);
      console.log(`  Reasons:           ${r.reasons.join(", ")}`);
      if (agreesWithServer !== null) {
        console.log(`  Agrees w/ server:  ${agreesWithServer}`);
      }
      console.log();
      console.log(`  Boundary: this verdict attests SIGNATURE + BINDING between the`);
      console.log(`  presented request and response. It does not attest approver`);
      console.log(`  presence, organizational authority, quorum, or execution —`);
      console.log(`  those live in kernel records with their own verifiers`);
      console.log(`  (strix-verify quorum <decisionId>, strix-verify <evidenceId>).`);
      console.log();
    }
    process.exit(r.verdict === "VERIFIED" ? 0 : r.verdict === "UNVERIFIABLE" ? 1 : 1);
  } catch (err) {
    console.error(`strix-verify physical-approval: ${err.message}`);
    process.exit(2);
  }
}

// Selective-disclosure bundle (run_commitment_v1) — independent offline
// verification: own SCJ-compatible canonicalization + own RFC 6962 walk
// (src/disclosure.mjs; zero shared code with the producer). Without --jwks
// the verdict caps at UNVERIFIABLE, never INVALID (SD-5), and every result
// prints "Completeness: NOT PROVEN" (SD-1 — a root proves inclusion +
// consistency of the presented slice, structurally never the whole run).
if (args[0] === "disclosure") {
  let jwksPath = null;
  let jsonOut = false;
  const positional = [];
  for (let i = 1; i < args.length; i++) {
    if (args[i] === "--jwks" && args[i + 1]) jwksPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }
  const bundlePath = positional[0];
  if (!bundlePath) {
    console.error(
      "Missing bundle path. Usage: strix-verify disclosure <bundle.json> [--jwks <path>] [--json]",
    );
    process.exit(2);
  }
  try {
    const { verifyDisclosureBundle } = await import("../src/disclosure.mjs");
    const bundle = JSON.parse(await fs.readFile(bundlePath, "utf8"));
    const jwks = jwksPath ? JSON.parse(await fs.readFile(jwksPath, "utf8")) : null;
    const r = verifyDisclosureBundle(bundle, jwks ? { jwks } : {});
    if (jsonOut) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      const p = bundle?.commitment?.payload ?? {};
      console.log(`Disclosure bundle:   ${bundlePath}`);
      console.log(`  Run:               ${p.runId ?? "(unknown)"} (${p.runKind ?? "?"})`);
      console.log(`  Committed at:      ${p.committedAt ?? "?"}`);
      console.log(`  Leaves committed:  ${p.leafCount ?? "?"}`);
      console.log(`  Records disclosed: ${bundle?.disclosed?.length ?? 0}`);
      console.log(`  Verdict:           ${r.verdict}`);
      console.log(`  Reasons:           ${r.reasons.join(", ")}`);
      for (const pr of r.perRecord) {
        console.log(`    leaf ${pr.leafIndex}: ${pr.verdict} (${pr.reason})`);
      }
      console.log(`  Completeness:      NOT PROVEN — a root proves the slice`);
      console.log(`                     belongs to the sealed run, never that`);
      console.log(`                     it is the whole run.`);
      if (!jwksPath) {
        console.log(`  Note: no --jwks supplied; verdict capped at UNVERIFIABLE.`);
      }
    }
    process.exit(r.verdict === "VERIFIED" ? 0 : r.verdict === "UNVERIFIABLE" ? 3 : 1);
  } catch (err) {
    console.error(`strix-verify disclosure: ${err.message}`);
    process.exit(2);
  }
}

// Governed agent navigation session (agent_navigation_evidence_v1 sealed under
// a run_commitment_v1 of runKind "agent_session") — independent offline
// verification: own SCJ-compatible canonicalization, own per-event content
// addressing, own chain walk, own RFC 6962 Merkle root (src/agent-session.mjs;
// zero shared code with the producer). Without --jwks the verdict caps at
// UNVERIFIABLE, never INVALID (NAV-7). Every result prints the two honesty
// boundaries: completeness is NOT PROVEN (NAV-3) and the verdict says nothing
// about whether the review's findings are correct (NAV-4).
if (args[0] === "agent-session") {
  let jwksPath = null;
  let jsonOut = false;
  const positional = [];
  for (let i = 1; i < args.length; i++) {
    if (args[i] === "--jwks" && args[i + 1]) jwksPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }
  const bundlePath = positional[0];
  if (!bundlePath) {
    console.error(
      "Missing bundle path. Usage: strix-verify agent-session <bundle.json> [--jwks <path>] [--json]",
    );
    process.exit(2);
  }
  try {
    const { verifyAgentSessionBundle } = await import("../src/agent-session.mjs");
    const bundle = JSON.parse(await fs.readFile(bundlePath, "utf8"));
    const jwks = jwksPath ? JSON.parse(await fs.readFile(jwksPath, "utf8")) : null;
    const r = verifyAgentSessionBundle(bundle, jwks ? { jwks } : {});
    if (jsonOut) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      const p = bundle?.commitment?.payload ?? {};
      const screens = new Set(
        (Array.isArray(bundle?.events) ? bundle.events : [])
          .map((e) => e?.payload?.screen)
          .filter((s) => typeof s === "string"),
      );
      console.log(`Agent session bundle: ${bundlePath}`);
      console.log(`  Session:            ${p.runId ?? "(unknown)"}`);
      console.log(`  Capability:         ${bundle?.events?.[0]?.payload?.capabilityId ?? "?"}`);
      console.log(`  Committed at:       ${p.committedAt ?? "?"}`);
      console.log(`  Events committed:   ${p.leafCount ?? "?"}`);
      console.log(`  Events presented:   ${r.eventCount}`);
      console.log(`  Screens observed:   ${screens.size}`);
      console.log(`  Chain head:         ${r.chainHead ?? "(none)"}`);
      console.log(`  Verdict:            ${r.verdict}`);
      console.log(`  Reasons:            ${r.reasons.join(", ")}`);
      console.log(`  Anchored by:        ${r.integrityAnchoredBy}`);
      const fb = r.findingsBinding ?? { verdict: "?", reasons: [], perFinding: [] };
      console.log(`  Findings binding:   ${fb.verdict} (${fb.reasons.join(", ")})`);
      for (const pf of fb.perFinding) {
        if (pf.verdict !== "VERIFIED") {
          console.log(`    ${pf.findingId}: ${pf.verdict} (${pf.reason})`);
        }
      }
      console.log(`  Completeness:       NOT PROVEN — this proves the presented`);
      console.log(`                      events are the ones sealed under the`);
      console.log(`                      signed root, in that order, unedited.`);
      console.log(`                      It cannot prove the agent recorded`);
      console.log(`                      everything it did.`);
      console.log(`  Review correctness: NOT PROVEN — findings are a model's`);
      console.log(`                      opinion, bound to observed screens but`);
      console.log(`                      never certified by this verdict.`);
      if (!jwksPath) {
        console.log(`  Note: no --jwks supplied; verdict capped at UNVERIFIABLE.`);
      }
    }
    // Exit code is the worst of session integrity and finding binding: a
    // deliverable whose findings cite screens that were never visited is not
    // a clean pass, even when the session itself verifies.
    const rank = { VERIFIED: 0, UNVERIFIABLE: 3, INVALID: 1 };
    const worst =
      r.verdict === "INVALID" || r.findingsBinding?.verdict === "INVALID"
        ? "INVALID"
        : r.verdict === "UNVERIFIABLE"
          ? "UNVERIFIABLE"
          : "VERIFIED";
    process.exit(rank[worst]);
  } catch (err) {
    console.error(`strix-verify agent-session: ${err.message}`);
    process.exit(2);
  }
}

// Governed Loop v1 — independent lifecycle-chain verification. Fetches
// GET /api/public/proof/loop/<id> and re-derives LP-9 chain integrity + LP-7
// terminal state with the verifier's own hash + Ed25519 algebra. Per
// docs/architecture/governed-loop-v1.md.
if (args[0] === "loop") {
  let base = null;
  let proofPath = null;
  let jwksPath = null;
  let jsonOut = false;
  const positional = [];
  for (let i = 1; i < args.length; i++) {
    if (args[i] === "--base" && args[i + 1]) base = args[++i];
    else if (args[i] === "--proof" && args[i + 1]) proofPath = args[++i];
    else if (args[i] === "--jwks" && args[i + 1]) jwksPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }

  try {
    const loopId = positional[0];
    if (!loopId) {
      console.error(
        "Missing loopId. Usage: strix-verify loop <loopId> [--base <url>] [--proof <file>] [--jwks <path>] [--json]",
      );
      process.exit(2);
    }
    const opts = {};
    if (base) opts.base = base;
    if (proofPath) opts.proof = JSON.parse(await fs.readFile(proofPath, "utf8"));
    if (jwksPath) {
      const parsed = await readJsonFile(jwksPath);
      opts.jwks = "keys" in parsed ? parsed : { keys: [parsed] };
    }

    const r = await verifyLoop(loopId, opts);

    if (jsonOut) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — Governed Loop v1`);
      console.log("─".repeat(56));
      console.log(`  Loop:              ${r.loopId ?? loopId}`);
      console.log(`  Chain OK (LP-9):   ${r.chainOk ?? "—"}`);
      console.log(`  Terminal state:    ${r.terminalState ?? "—"}`);
      if (r.counts) {
        console.log(`  Iterations:        ${r.counts.iterations}`);
        console.log(`  Admitted:          ${r.counts.admitted}`);
        console.log(`  Denied:            ${r.counts.denied}`);
        console.log(`  Blocked branches:  ${r.counts.blockedBranches}`);
      }
      if (r.signatures) {
        console.log(`  Signatures valid:  ${r.signatures.valid}/${r.signatures.checked}`);
      }
      console.log(`  Status:            ${r.verificationStatus}`);
      if (r.reason) console.log(`  Reason:            ${r.reason}`);
      if (r.agreesWithServer !== null && r.agreesWithServer !== undefined) {
        console.log(`  Agrees w/ server:  ${r.agreesWithServer}`);
      }
      if (r.error) console.log(`  Error:             ${r.error}`);
      console.log();
    }
    if (r.error || r.verificationStatus === "ERROR") process.exit(2);
    // Only VERIFIED is a success exit — UNVERIFIABLE means signatures were
    // never checked (chain integrity only) and must not read as "passed".
    process.exit(r.verificationStatus === "VERIFIED" ? 0 : 1);
  } catch (err) {
    console.error(`strix-verify loop: ${err.message}`);
    process.exit(2);
  }
}

// Offline proof bundle export — the customer-facing CLI half of
// docs/architecture/offline-proof-bundle-v1.md §"Export surface" (the other
// half is the Console "Download proof bundle" button). Fetches the
// already-live producer route and writes the bundle to a file. Deliberately
// does NOT verify — export and verify stay two separate commands, same as
// everywhere else in this CLI: `node scripts/verify-offline-bundle.mjs` (or
// the offline bundle verifier in solo-builder-core) is the next step.
if (args[0] === "proof") {
  const sub = args[1];
  if (sub !== "export") {
    console.error(`Unknown proof subcommand: ${sub ?? "(none)"}. Expected 'export'.`);
    process.exit(2);
  }

  let proofBase = null;
  let outPath = null;
  let jsonOut = false;
  const positional = [];
  for (let i = 2; i < args.length; i++) {
    if ((args[i] === "-o" || args[i] === "--output") && args[i + 1]) outPath = args[++i];
    else if (args[i] === "--proof-base" && args[i + 1]) proofBase = args[++i];
    else if (args[i] === "--json") jsonOut = true;
    else positional.push(args[i]);
  }

  const evidenceId = positional[0];
  if (!evidenceId) {
    console.error(
      "Missing evidenceId. Usage: strix-verify proof export <evidenceId> [-o <path>] [--proof-base <url>] [--json]",
    );
    process.exit(2);
  }

  try {
    const opts = {};
    if (proofBase) opts.proofBase = proofBase;
    const result = await exportOfflineBundle(evidenceId, opts);

    if (!result.ok) {
      if (jsonOut) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log();
        console.log(`@strixgov/verifier — Offline Proof Bundle Export`);
        console.log("─".repeat(56));
        console.log(`  Evidence ID:       ${evidenceId}`);
        console.log(`  HTTP status:       ${result.status}`);
        console.log(`  Error:             ${result.error ?? "(unknown)"}`);
        if (result.message) console.log(`  Message:           ${result.message}`);
        if (result.prerequisites) {
          console.log(`  Prerequisites:     ${result.prerequisites.status}`);
          for (const item of result.prerequisites.items ?? []) {
            console.log(`    ${item.ready ? "✓" : "✗"} ${item.id}`);
          }
        }
        console.log();
        console.log(`  (no file written)`);
        console.log();
      }
      // A structured non-200 answer (404/422/429/501) is a real, non-network
      // answer — FAILED semantics (exit 1), not ERROR (exit 2).
      process.exit(1);
    }

    const defaultName = `evidence_v1_${evidenceId}.bundle.json`;
    const target = outPath ?? defaultName;
    const serialized = JSON.stringify(result.bundle, null, 2);

    if (jsonOut) {
      console.log(serialized);
    } else {
      await fs.writeFile(target, serialized, "utf8");
      console.log();
      console.log(`@strixgov/verifier — Offline Proof Bundle Export`);
      console.log("─".repeat(56));
      console.log(`  Evidence ID:       ${evidenceId}`);
      console.log(`  HTTP status:       ${result.status}`);
      console.log(`  Written to:        ${target}`);
      console.log();
      console.log(`  This command exports only — it does not verify. Next step:`);
      console.log(`    node scripts/verify-offline-bundle.mjs ${target}`);
      console.log();
    }
    process.exit(0);
  } catch (err) {
    console.error(`strix-verify proof export: ${err.message}`);
    process.exit(2);
  }
}

// Database changes with no receipt behind them (offline)
if (args[0] === "changes") {
  try {
    const { file, receipts: receiptsPath, jwks, logins, maxAgeMs, json } = parseChangesArgs(args.slice(1));
    const parsed = await readJsonFile(jwks);
    const receipts = await readJsonLines(receiptsPath);
    const chain = await verifyReceiptChain(receipts, { jwks: "keys" in parsed ? parsed : { keys: [parsed] } });
    const result = verifyDatabaseChanges({
      changes: await readJsonLines(file), receipts, receiptResults: chain.receipts, otherLogins: logins, maxAgeMs,
    });
    result.chainValid = chain.chainValid;
    if (json) console.log(JSON.stringify(result, null, 2));
    else printChanges(result);
    process.exit(result.ok && chain.chainValid ? 0 : 1);
  } catch (err) {
    console.error(`Fatal error: ${err.message}`);
    process.exit(2);
  }
}

// Tool-gateway receipt subcommands (offline-capable)
if (args[0] === "receipt" || args[0] === "chain") {
  const subcommand = args[0];
  const filePath = args[1];
  if (!filePath) {
    console.error(
      `Missing path. Usage: strix-verify ${subcommand} <path> [--jwks <path>]`,
    );
    process.exit(2);
  }
  let jwksPath = null;
  let jsonOut = false;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--jwks" && args[i + 1]) jwksPath = args[++i];
    else if (args[i] === "--json") jsonOut = true;
  }

  try {
    const approvalArgs = subcommand === "chain" ? parseApprovalArgs(args.slice(2)) : null;
    if (subcommand === "chain") {
      // A mistyped option would otherwise skip the check it asks for.
      const known = ["--jwks", "--json", "--witness", "--approvals", "--approver-key", "--require-approval", "--approval-max-age"];
      const unknown = args.slice(2).find((a) => a.startsWith("--") && !known.includes(a));
      if (unknown) throw new Error(`unknown option '${unknown}'`);
    }
    const witnessPath = subcommand === "chain" ? optionValue(args, "--witness") : null;
    const opts = {};
    if (jwksPath) {
      const parsed = await readJsonFile(jwksPath);
      opts.jwks = "keys" in parsed ? parsed : { keys: [parsed] };
    }

    const raw = await readTextFileNoBom(filePath);

    if (subcommand === "receipt") {
      const receipt = JSON.parse(raw);
      const result = await verifyReceipt(receipt, opts);
      if (jsonOut) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log();
        console.log(`@strixgov/verifier — Tool Gateway Receipt`);
        console.log("─".repeat(56));
        console.log(`  Receipt ID:        ${receipt.receiptId}`);
        console.log(`  Capability:        ${receipt.capabilityId}`);
        console.log(`  Action:            ${receipt.action}`);
        console.log(`  Decision:          ${receipt.decision}`);
        console.log(`  Risk:              ${receipt.risk}`);
        console.log(`  Mode:              ${receipt.mode}`);
        console.log(`  Signing key id:    ${receipt.signingKeyId}`);
        console.log(`  Hash valid:        ${result.hashValid}`);
        console.log(`  Signature present: ${result.signaturePresent}`);
        console.log(`  Signature valid:   ${result.signatureValid}`);
        console.log(`  Status:            ${result.verificationStatus}`);
        if (result.error) console.log(`  Error:             ${result.error}`);
        console.log();
      }
      if (result.error) process.exit(2);
      process.exit(result.verificationStatus === "VERIFIED" ? 0 : 1);
    }

    // chain — JSONL or JSON array
    const receipts = raw.trim().startsWith("[")
      ? JSON.parse(raw)
      : raw
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l));
    const result = await verifyReceiptChain(receipts, opts);
    if (witnessPath) result.witness = verifyReceiptWitness({ receipts, heads: await readJsonLines(witnessPath) });
    if (approvalArgs) {
      const records = approvalArgs.file ? await readJsonLines(approvalArgs.file) : [];
      result.approvals = verifyReceiptApprovals({
        receipts, receiptResults: result.receipts, records,
        approverKeys: approvalArgs.keys, requireFor: approvalArgs.requireFor, maxAgeMs: approvalArgs.maxAgeMs,
      });
    }
    if (jsonOut) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — Tool Gateway Receipt Chain`);
      console.log("─".repeat(56));
      console.log(`  Receipts:          ${result.count}`);
      console.log(`  Chain valid:       ${result.chainValid}`);
      if (result.brokenAt) {
        console.log(`  Broken at:         ${result.brokenAt}`);
      }
      let signedOk = 0;
      for (const r of result.receipts) {
        if (r.verificationStatus === "VERIFIED") signedOk++;
      }
      console.log(`  Signatures valid:  ${signedOk}/${result.count}`);

      // Per-receipt detail when anything failed. Mirrors the quorum
      // path's behavior — a count-only summary leaves an auditor with
      // no way to tell which receipt broke and why.
      const anyFailed =
        !result.chainValid || signedOk !== result.count;
      if (anyFailed) {
        console.log();
        console.log(`  Receipts (${result.receipts.length}):`);
        for (const r of result.receipts) {
          const sigTag = r.verificationStatus === "VERIFIED" ? "✓" : "✗";
          const linkTag = r.linkOk === false ? "  link✗" : "";
          console.log(
            `    ${sigTag} ${(r.receiptId ?? "—").padEnd(28)} ${r.verificationStatus.padEnd(18)}${linkTag}`,
          );
          if (r.error) console.log(`        error: ${r.error}`);
        }
      }
      if (result.approvals) printApprovals(result.approvals);
      if (result.witness) printWitness(result.witness);
      console.log();
    }
    if (!result.chainValid) process.exit(1);
    if (result.approvals && !result.approvals.ok) process.exit(1);
    if (result.witness && !result.witness.ok) process.exit(1);
    const allSigned = result.receipts.every(
      (r) => r.verificationStatus === "VERIFIED",
    );
    process.exit(allSigned ? 0 : 1);
  } catch (err) {
    console.error(`Fatal error: ${err.message}`);
    process.exit(2);
  }
}

// Approval artifact subcommand
if (args[0] === "approval" || args[0] === "quorum") {
  const subcommand = args[0];
  const id = args[1];
  if (!id) {
    console.error(`Missing ID. Usage: strix-verify ${subcommand} <id>`);
    process.exit(2);
  }

  const subOpts = {};
  let subJson = false;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--proof-base" && args[i + 1]) {
      subOpts.proofBase = args[++i];
    } else if (args[i] === "--jwks-base" && args[i + 1]) {
      subOpts.jwksBase = args[++i];
    } else if (args[i] === "--json") {
      subJson = true;
    }
  }

  try {
    const result = subcommand === "approval"
      ? await verifyApprovalArtifact({ artifactId: id, ...subOpts })
      : await verifyApprovalQuorum({ decisionId: id, ...subOpts });

    if (subJson) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — ${subcommand === "approval" ? "Approval Artifact" : "Approval Quorum"} ${id}`);
      console.log("─".repeat(64));
      if (result.error) {
        console.log(`Error: ${result.error}`);
      } else if (subcommand === "approval") {
        console.log(`  Hash valid:        ${result.hashValid}`);
        console.log(`  Signature present: ${result.signaturePresent}`);
        console.log(`  Signature valid:   ${result.signatureValid}`);
        console.log(`  Status:            ${result.verificationStatus}`);
      } else {
        console.log(`  Required:          ${result.requiredApprovals}`);
        console.log(`  Valid approvals:   ${result.validApprovals}`);
        console.log(`  Quorum satisfied:  ${result.quorumSatisfied}`);
        console.log(`  Chain continuous:  ${result.chainContinuous}`);

        // Per-artifact detail. Print compactly when everything verifies;
        // print full failure reasons when any artifact didn't VERIFY.
        const all = result.results ?? [];
        if (all.length > 0) {
          console.log();
          console.log(`  Artifacts (${all.length}):`);
          for (const v of all) {
            const tag = v.verificationStatus === "VERIFIED" ? "✓" : "✗";
            const seq = v.sequenceNum ?? "?";
            const id = v.record?.id ?? v.record?.approvalId ?? "—";
            console.log(`    ${tag} #${seq}  ${v.verificationStatus.padEnd(18)} ${id}`);
            if (v.verificationStatus !== "VERIFIED" && v.error) {
              console.log(`        error: ${v.error}`);
            }
          }
        }

        // If chain broke, point at the first link that broke. The chain
        // walk in verifyApprovalQuorum stops at the first mismatch.
        if (!result.chainContinuous && all.length > 0) {
          console.log();
          console.log(`  Chain note: first artifact whose proofChainHash`);
          console.log(`  did not match the previous artifact's recomputed`);
          console.log(`  canonical hash. If individual artifacts above`);
          console.log(`  show VERIFIED, the chain mismatch is the server`);
          console.log(`  response shape — re-fetch and re-run.`);
        }
      }
      console.log();
    }

    const ok = subcommand === "approval"
      ? result.verificationStatus === "VERIFIED"
      : result.quorumSatisfied && result.chainContinuous;
    if (result.error) process.exit(2);
    process.exit(ok ? 0 : 1);
  } catch (err) {
    console.error(`Fatal error: ${err.message}`);
    process.exit(2);
  }
}

// Consumer Trust Mark v1 — independent grant verification.
// Fetches the published grant from GET /api/public/proof/trustmark/<grantId>
// and re-derives rules 1–8 offline against the live Strix authority JWKS. Per
// docs/architecture/consumer-trust-mark-v1.md (ADR-029). TM-1 is ACTIVE (the
// §6 promotion), so a fully-valid grant + fresh coverage reports VERIFIED.
// For a 0.7.0 grant (signed kernel_policy_hash + coverage_window_seconds) rule 9
// (coverage) is ALSO re-derived here from the licensee heartbeat — trusting only
// the authority signature + the licensee key custody. `--no-coverage` skips it.
if (args[0] === "trustmark") {
  const grantId = args[1];
  if (!grantId) {
    console.error("Missing grantId. Usage: strix-verify trustmark <grantId> [--proof-base <url>] [--jwks-base <url>] [--json]");
    process.exit(2);
  }
  const opts = {};
  let jsonOut = false;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === "--proof-base" && args[i + 1]) opts.proofBase = args[++i];
    else if (args[i] === "--jwks-base" && args[i + 1]) opts.jwksBase = args[++i];
    else if (args[i] === "--revocations" && args[i + 1]) opts.revocationsUrl = args[++i];
    else if (args[i] === "--no-coverage") opts.coverage = false;
    else if (args[i] === "--json") jsonOut = true;
  }

  try {
    const r = await verifyTrustMark(grantId, opts);
    if (jsonOut) {
      console.log(JSON.stringify(r, null, 2));
    } else {
      console.log();
      console.log(`@strixgov/verifier — Consumer Trust Mark (TM-1) ${grantId}`);
      console.log("─".repeat(64));
      if (r.error) {
        console.log(`  Error:             ${r.error}`);
      } else {
        console.log(`  Licensee:          ${r.licenseeId ?? "—"}`);
        console.log(`  Mark class:        ${r.markClass ?? "—"}`);
        console.log(`  Surface origin:    ${r.surfaceOrigin ?? "—"}`);
        console.log(`  Capability active: ${r.capabilityActive}${r.capabilityActive ? "" : "  (TM-1 not ACTIVE)"}`);
        console.log(`  Grant verified:    ${r.valid}  (rules 1–8: schema · signature · capability · mark_class · surface_origin · heartbeat_key · validity_window)`);
        if (!r.valid && r.reason) console.log(`  Reason:            ${r.reason}`);
        if (r.coverageIndependent) {
          // Rule 9 re-derived here from the grant's signed comparands + the licensee
          // heartbeat — trusting only the authority signature + the licensee key custody.
          console.log(`  Coverage (rule 9): ${r.coverageStatus}${r.coverageReason ? `  (${r.coverageReason})` : ""}  — independently re-derived`);
          console.log(`                     trusting the grant's authority signature + the licensee heartbeat-key custody`);
          console.log(`                     (a holder of that key can emit fresh heartbeats with a dead kernel — TEE attestation is out of scope)`);
        } else if (r.serverReported) {
          console.log(`  Coverage (rule 9): ${r.serverReported.coverage ?? "—"}  ·  badge ${r.serverReported.badge ?? "—"}  (server advisory — legacy 0.6.0 grant has no signed comparands; re-mint to 0.7.0 for independent coverage)`);
        }
        console.log(`  Revocation (r10):  ${r.revocationStatus ?? "not checked (no list source)"}`);
        console.log(`  Status:            ${r.valid ? "VERIFIED" : "NOT VERIFIED"}`);
      }
      console.log();
    }
    if (r.error) process.exit(2);
    process.exit(r.valid ? 0 : 1);
  } catch (err) {
    console.error(`strix-verify trustmark: ${err.message}`);
    process.exit(2);
  }
}

const evidenceId = args[0];
const options = {};
let jsonOutput = false;

for (let i = 1; i < args.length; i++) {
  if (args[i] === "--proof-base" && args[i + 1]) {
    options.proofBase = args[++i];
  } else if (args[i] === "--jwks-base" && args[i + 1]) {
    options.jwksBase = args[++i];
  } else if (args[i] === "--verify-base" && args[i + 1]) {
    options.verifyBase = args[++i];
  } else if (args[i] === "--include-attestations") {
    options.includeAttestations = true;
  } else if (args[i] === "--require-key-standing") {
    options.requireKeyStanding = true;
  } else if (args[i] === "--asserted-signing-time" && args[i + 1]) {
    options.assertedSigningTime = args[++i];
  } else if (args[i] === "--json") {
    jsonOutput = true;
  }
}

// ─── Verification ─────────────────────────────────────────────────────────────

const RESET = "\x1b[0m";
const GREEN = "\x1b[32m";
const RED = "\x1b[31m";
const YELLOW = "\x1b[33m";
const CYAN = "\x1b[36m";
const DIM = "\x1b[2m";
const BOLD = "\x1b[1m";

function statusColor(status) {
  if (status === "VERIFIED") return GREEN;
  // UNVERIFIABLE is amber, never red: an unresolvable key means "cannot
  // verify", not "invalid". Painting it red is the false-negative the
  // Proof Explorer's four-state vocabulary exists to prevent.
  if (
    status === "LEGACY_UNSIGNED" ||
    status === "UNSIGNED" ||
    status === "UNVERIFIABLE"
  ) {
    return YELLOW;
  }
  return RED;
}

function checkMark(ok) {
  return ok ? `${GREEN}✓${RESET}` : `${RED}✗${RESET}`;
}

/** Tri-state marker: true / false / null ("not checked"). */
function triMark(v) {
  if (v === true) return `${GREEN}✓${RESET}`;
  if (v === false) return `${RED}✗${RESET}`;
  return `${DIM}–${RESET}`;
}

function fmtTri(v) {
  return v === null || v === undefined ? "not checked" : String(v);
}

try {
  // E1.5: when --include-attestations is set, route through the
  // attestation-aware verifier. Result shape is a superset of base verify.
  const result = options.includeAttestations
    ? await verifyWithAttestations(evidenceId, options)
    : await verify(evidenceId, options);

  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log();
    console.log(
      `${BOLD}@strixgov/verifier${RESET} — Evidence Record #${evidenceId}`
    );
    console.log(`${"─".repeat(52)}`);

    if (result.error) {
      console.log(`${RED}Error: ${result.error}${RESET}`);
      if (/Network error fetching/.test(result.error)) {
        console.log("");
        console.log(`${DIM}If you're behind a corporate proxy, VPN, or air-gapped network,${RESET}`);
        console.log(`${DIM}see the Troubleshooting section:${RESET}`);
        console.log(`  https://www.npmjs.com/package/@strixgov/verifier#troubleshooting`);
        console.log("");
        console.log(`${DIM}To use a custom deployment instead of www.strixgov.com:${RESET}`);
        console.log(`  strix-verify <id> --proof-base https://your.host --jwks-base https://your.host`);
      }
      process.exit(2);
    }

    // Never render unsigned API convenience fields beside a verified label.
    const record = result.authenticatedRecord;
    if (!record && result.record) {
      console.log(`${DIM}Record summary unavailable: no authenticated signed fields.${RESET}`);
    }
    if (record) {
      console.log(
        `${DIM}Capability:${RESET}  ${record.capabilityId ?? "unknown"}`
      );
      console.log(
        `${DIM}Action:${RESET}      ${record.action ?? record.decision ?? "unknown"}`
      );
      console.log(
        `${DIM}Actor:${RESET}       ${record.actorId ?? record.actor?.id ?? "unknown"}`
      );
      console.log(
        `${DIM}Created:${RESET}     ${record.createdAt ?? "unknown"}`
      );
      console.log(
        `${DIM}Key ID:${RESET}      ${record.signingKeyId ?? "none"}`
      );
      console.log();
    }

    console.log(`${BOLD}Record${RESET}`);
    console.log(`${"─".repeat(52)}`);
    console.log(`${DIM}Record type:${RESET}     ${result.recordType ?? "unknown"}`);
    console.log(`${DIM}Schema version:${RESET}  ${result.schemaVersion ?? "unknown"}`);
    console.log(`${DIM}Signature alg:${RESET}   ${result.signatureAlgorithm ?? "n/a"}`);
    console.log(`${DIM}Signing key:${RESET}     ${record?.signingKeyId ?? "none"}`);
    console.log();

    console.log(`${BOLD}Verification Results${RESET}`);
    console.log(`${"─".repeat(52)}`);
    // Decision-content hashing is independent of key resolution/signature.
    const hashChecked = result.hashValid !== null;
    console.log(
      `  ${hashChecked ? checkMark(result.hashValid) : triMark(null)} ` +
        `Hash valid:          ${hashChecked ? result.hashValid : "not checked"}`
    );
    if (result.hashReason) console.log(`       ${DIM}hash: ${result.hashReason}${RESET}`);
    if (result.fieldMismatches?.length) console.log(`  Field mismatches:    ${result.fieldMismatches.join(", ")}`);
    if (result.verificationScope) console.log(`  Verified scope:      ${result.verificationScope}`);
    if (result.validatingKey) {
      console.log(`  Validating key:      ${result.validatingKey.fingerprint} (kid ${result.validatingKey.kid})`);
      console.log(
        `  Key resolution:      ${result.keyResolution?.candidateCount} candidate(s) under this kid, ` +
          `${result.keyResolution?.distinctEligibleKeys} eligible, match basis ${result.keyResolution?.matchBasis}`
      );
    }
    if (result.dimensions) {
      const d = result.dimensions;
      console.log(`  Key standing:        ${d.keyStanding}${d.keyStanding === "NOT_ESTABLISHED" ? ` (${result.validatingKey?.standingReason ?? "not established"})` : ""}`);
      console.log(`  Signing time:        ${d.signingTime}${d.signingTime === "CLAIMED_ONLY" ? " (createdAt is the signer's own claim)" : ""}`);
      if (result.authority) console.log(`  Authority:           ${result.authority.level} (${result.authority.basis})`);
      console.log(`  ${DIM}Dimensions: signature ${d.signature} · payload ${d.canonicalPayload} · content-hash ${d.contentHash} · chain ${d.proofChain} · execution ${d.execution}${RESET}`);
    }
    console.log(
      `  ${triMark(result.chainValid)} Chain valid:         ${fmtTri(result.chainValid)}`
    );
    console.log(
      `  ${checkMark(result.signaturePresent)} Signature present:   ${result.signaturePresent}`
    );
    console.log(
      `  ${checkMark(result.signatureValid)} Signature valid:     ${result.signatureValid}`
    );
    if (result.chainValid === null && result.chainReason) {
      console.log(`       ${DIM}chain: ${result.chainReason}${RESET}`);
    }
    console.log();

    const color = statusColor(result.verificationStatus);
    console.log(
      `  ${BOLD}Status: ${color}${result.verificationStatus}${RESET}`
    );
    if (result.verificationReason) {
      console.log(`  ${DIM}Reason: ${result.verificationReason}${RESET}`);
      if (result.verificationReasonText) {
        console.log(`  ${DIM}        ${result.verificationReasonText}${RESET}`);
      }
    }
    console.log();

    if (result.verificationStatus === "VERIFIED") {
      console.log(
        `${GREEN}The signed envelope verifies against the supplied JWKS.${RESET}`
      );
      console.log(
        `${DIM}${result.hashValid === true ? "Decision-content hash independently recomputed and matched." : "Decision-content hash not recomputed; envelope authenticity only."} Chain continuity not checked.${RESET}`
      );
    } else if (result.verificationStatus === "LEGACY_UNSIGNED") {
      console.log(
        `${YELLOW}This is a pre-Signed Evidence v1 record (no signature).${RESET}`
      );
      console.log(
        `${YELLOW}No signed provenance is established. Consult the individual hash result.${RESET}`
      );
    } else if (result.verificationStatus === "UNVERIFIABLE") {
      // Cannot verify is not proven wrong. Saying "tampered" here would be a
      // false accusation against a record that may be perfectly valid against
      // a JWKS this verifier was never given.
      console.log(
        `${YELLOW}This record could NOT be verified, and that is not the same as invalid.${RESET}`
      );
      console.log(
        `${YELLOW}No conclusion about tampering is warranted. Supply the correct JWKS${RESET}`
      );
      console.log(
        `${YELLOW}with --jwks-base <url> and re-run before drawing any conclusion.${RESET}`
      );
    } else {
      console.log(
        `${RED}Record verification failed: ${result.verificationReason}.${RESET}`
      );
      console.log(
        `${RED}Consult the signature, field-binding and hash results separately.${RESET}`
      );
    }
    console.log();

    // ── E1.5: render attestations if --include-attestations was passed ───
    if (options.includeAttestations) {
      console.log(`${BOLD}Linked Attestations${RESET}`);
      console.log(`${"─".repeat(52)}`);
      const atts = result.attestations ?? [];
      if (atts.length === 0) {
        console.log(`${DIM}  (no attestations found)${RESET}`);
      } else {
        for (const a of atts) {
          const color = statusColor(a.verificationStatus);
          console.log(
            `  ${checkMark(a.verificationStatus === "VERIFIED")} ` +
              `[${a.attestationType}] ${color}${a.verificationStatus}${RESET}`,
          );
          if (a.attestationType === "ACTOR" && a.actorType) {
            console.log(
              `       ${DIM}actor:${RESET} ${a.actorType}` +
                (a.actorId ? ` (${a.actorId})` : "") +
                (a.agentId ? ` agent=${a.agentId}` : "") +
                (a.onBehalfOf ? ` onBehalfOf=${a.onBehalfOf}` : ""),
            );
          }
        }
      }
      console.log();
      const ccolor = statusColor(
        result.compositeStatus === "FULLY_VERIFIED" ||
          result.compositeStatus === "EVIDENCE_VERIFIED"
          ? "VERIFIED"
          : "FAIL",
      );
      console.log(
        `  ${BOLD}Composite: ${ccolor}${result.compositeStatus}${RESET}`,
      );
      console.log();
    }
  }

  // Exit code based on verification status
  if (result.verificationStatus === "VERIFIED") {
    process.exit(0);
  } else if (result.error) {
    process.exit(2);
  } else {
    process.exit(1);
  }
} catch (err) {
  if (jsonOutput) {
    const payload = { error: err.message, verificationStatus: "ERROR" };
    if (err.url) payload.attemptedUrl = err.url;
    console.log(JSON.stringify(payload));
  } else {
    console.error(`${RED}Fatal error: ${err.message}${RESET}`);
    if (/Network error fetching/.test(err.message)) {
      console.error("");
      console.error(`${DIM}If you're behind a corporate proxy, VPN, or air-gapped network,${RESET}`);
      console.error(`${DIM}see the Troubleshooting section:${RESET}`);
      console.error(`  https://www.npmjs.com/package/@strixgov/verifier#troubleshooting`);
      console.error("");
      console.error(`${DIM}To use a custom deployment instead of www.strixgov.com:${RESET}`);
      console.error(`  strix-verify <id> --proof-base https://your.host --jwks-base https://your.host`);
    }
  }
  process.exit(2);
}

