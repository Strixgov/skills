#!/usr/bin/env python3
"""Action-point scanner for /strix-wire.

Walks the working tree, matches a curated set of high-confidence patterns,
and prints a ranked list of candidates the skill can wrap with
``governedAction()``.

Two tiers of coverage (GSD-1 — governed surface discovery):

* **Consequential action points** — irreversible mutations (payments,
  refunds, deletes, sends, schema migrations, infra changes, IAM grants,
  flag flips, bulk exports, message publishes) plus the two consequential
  AI surfaces: agent runs (``ai.agent_run``) and LLM tool dispatch
  (``ai.tool_use``). These are first-proof eligible (PROOF-1) and rank
  first — on an AI-native codebase the agent loop or tool dispatch is
  the wrap target, not the incidental Stripe call.

* **Observe-only AI surfaces** — model calls, embeddings, retrieval
  (``ai.completion`` / ``ai.embedding`` / ``ai.retrieval``). Reported so
  the map is honest, but never selected as the first-proof wrap target:
  a model call is observability, not an irreversible side effect.

The patterns are deliberately conservative: false positives waste the
user's time; false negatives are fine because the user always has the
option to point at a specific function.

The PATTERNS block below is GENERATED from the single-source registry at
``src/solo_builder/pattern_catalog.py`` — edit the catalog, then run
``python -m solo_builder.pattern_catalog --generate-strix-wire``.

Run as:

    python3 scanner.py [--json] [--root PATH] [--limit N]

Exit codes:
    0  — at least one candidate found
    2  — no candidates found
    3  — invalid invocation
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

# js_receivers.py sits beside this file, which may be loaded by path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from js_receivers import JS_EXTS, can_match, client_names, split_call, statement  # noqa: E402

# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------

# BEGIN GENERATED PATTERNS (pattern_catalog) — DO NOT EDIT BY HAND
# Regenerate via: python -m solo_builder.pattern_catalog --generate-strix-wire
#
# Source of truth: src/solo_builder/pattern_catalog.py (GSD-1 Phase 0).
# Each pattern is: (regex, category, capability_id, confidence, extensions)
PATTERNS: list[tuple[str, str, str, str, frozenset[str]]] = [
    (
        r"\bstripe\.Charge\.create\s*\(",
        "payments",
        "payment.charge",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bstripe\.PaymentIntent\.create\s*\(",
        "payments",
        "payment.charge",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bstripe\.charges\.create\s*\(",
        "payments",
        "payment.charge",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bstripe\.paymentIntents\.create\s*\(",
        "payments",
        "payment.charge",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bstripe\.Refund\.create\s*\(",
        "payments",
        "payment.refund",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bstripe\.refunds\.create\s*\(",
        "payments",
        "payment.refund",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bprisma\.\w+\.delete(Many)?\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.delete_object\s*\(",
        "s3-delete",
        "storage.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.delete_objects\s*\(",
        "s3-delete",
        "storage.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"(?i)(?:alembic\.)?\bop\.(drop_|alter_|create_)",
        "schema-migration",
        "database.migrate",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\b(os\.remove|os\.unlink|shutil\.rmtree)\s*\(",
        "file-delete",
        "filesystem.delete",
        "medium",
        frozenset({".py"}),
    ),
    (
        r"\b[A-Za-z_][A-Za-z0-9_]*\.unlink\s*\(",
        "file-delete",
        "filesystem.delete",
        "medium",
        frozenset({".py"}),
    ),
    (
        r"\bfs\.(unlink|rm|unlinkSync|rmSync)\s*\(",
        "file-delete",
        "filesystem.delete",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bsendgrid\.[A-Za-z_]*[Ss]end[A-Za-z_]*\s*\(",
        "email-send",
        "email.send",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\btwilio[^\n]{0,80}\.messages\.create\s*\(",
        "sms-send",
        "sms.send",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bprisma\.\w+\.update(Many)?\s*\(",
        "db-update",
        "database.update",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.destroy\s*\(\s*\{\s*where",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.from\s*\([^()]*\)\s*\.delete\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.delete\s*\(\s*[\w$.]+\s*\)\s*\.where\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.(?:and|or)?[wW]here\w*\s*\(.*\)\s*\.del(?:ete)?\s*\(\s*\)",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.deleteFrom\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.del\s*\(\s*\)",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bknex\s*\([^()]*\)\s*\.(?:delete|truncate)\s*\(\s*\)",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\btypeorm\.(?:delete|remove|clear)\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.getRepository\s*\([^()]*\)\s*\.(?:delete|remove|clear)\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.createQueryBuilder\s*\([^()]*\)\s*\.delete\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.destroy\s*\(\s*\{\s*truncate",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.(?:deleteOne|findByIdAndDelete|findOneAndDelete|findByIdAndRemove|findOneAndRemove|dropDatabase)\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.collection\s*(?:<[^()]*>)?\s*\([^()]*\)\s*\.deleteMany\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"(?<![\w$.])[A-Z]\w*\.deleteMany\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bDelete(?:Item|Table)Command\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bnew\s+DeleteCommand\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])]\s*\.flush(?:all|db|All|Db)\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"[\w$\])](?<!cache)\s*\.(?:delete_many|delete_one|find_one_and_delete|drop_database|drop_collection)\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"(?i)\b\w*(?:table|dynamo|dynamodb|ddb|client)\.delete_item\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"[\w$\])]\s*\.flush(?:all|db)\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"""\bsession\.delete\s*\(\s*(?![rbfRBF]{0,2}[\"']|[\w.]*(?i:url|uri|endpoint|path|link|href))[\w(]""",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"(?<![\w.])delete\s*\(\s*[\w.]+\s*\)\s*\.where\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"[\w$\])]\s*\.query\s*\(.*\)\s*\.delete\s*\(\s*(?:synchronize_session\b[^()]*)?\)",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"[\w$\])]\s*\.query\.filter(?:_by)?\s*\(.*\)\s*\.delete\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"[\w$\])]\s*\.objects\b.*\.delete\s*\(\s*\)",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\b[A-Z]\w*\.delete\s*\(\s*\)\s*\.where\s*\(",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".py"}),
    ),
    (
        r"""(?i)["']\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|TRUNCATE)\s+""",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".go", ".js", ".jsx", ".mjs", ".mts", ".py", ".rb", ".ts", ".tsx"}),
    ),
    (
        r"(?i)(?:[(=,:?+\[>]\s*|[\w$\])]|\breturn\s+)`\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|TRUNCATE)\s+",
        "db-delete",
        "database.delete",
        "high",
        frozenset({".cjs", ".cts", ".go", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bDeleteObjects?Command\s*\(",
        "s3-delete",
        "storage.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.deleteObjects?\s*\(",
        "s3-delete",
        "storage.delete",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.put_object\s*\(",
        "s3-write",
        "storage.write",
        "medium",
        frozenset({".py"}),
    ),
    (
        r"\bPutObjectCommand\s*\(",
        "s3-write",
        "storage.write",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bnodemailer\b[^\n]{0,80}\.sendMail\s*\(",
        "email-send",
        "email.send",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bstripe\.\w+\.create\s*\(",
        "payments",
        "payment.charge",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bSendGridAPIClient\b",
        "email-send",
        "email.send",
        "medium",
        frozenset({".py"}),
    ),
    (
        r"(?i)\bprisma migrate (deploy|reset)\b",
        "schema-migration",
        "database.migrate",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bterraform\s+destroy\b",
        "infra-destroy",
        "infra.destroy",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bpulumi\s+destroy\b",
        "infra-destroy",
        "infra.destroy",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bkubectl\s+delete\b",
        "infra-destroy",
        "infra.destroy",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.terminate_instances\s*\(",
        "infra-destroy",
        "infra.destroy",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.delete_stack\s*\(",
        "infra-destroy",
        "infra.destroy",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bterraform\s+apply\b",
        "infra-apply",
        "infra.apply",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bpulumi\s+up\b",
        "infra-apply",
        "infra.apply",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bkubectl\s+apply\b",
        "infra-apply",
        "infra.apply",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.attach_role_policy\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.attach_user_policy\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.put_user_policy\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.put_role_policy\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.create_access_key\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.add_user_to_group\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bAttachRolePolicyCommand\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bAttachUserPolicyCommand\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bPutUserPolicyCommand\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bCreateAccessKeyCommand\s*\(",
        "iam-grant",
        "iam.grant",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.detach_role_policy\s*\(",
        "iam-revoke",
        "iam.revoke",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.detach_user_policy\s*\(",
        "iam-revoke",
        "iam.revoke",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.delete_role_policy\s*\(",
        "iam-revoke",
        "iam.revoke",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.delete_access_key\s*\(",
        "iam-revoke",
        "iam.revoke",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bDetachRolePolicyCommand\s*\(",
        "iam-revoke",
        "iam.revoke",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bDeleteAccessKeyCommand\s*\(",
        "iam-revoke",
        "iam.revoke",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.(?:enable|disable)_feature_flag\s*\(",
        "flag-flip",
        "flag.flip",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bfeature_?[Ff]lags?\.(?:update|toggle|enable|disable|set)\w*\s*\(",
        "flag-flip",
        "flag.flip",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"/api/v2/flags",
        "flag-flip",
        "flag.flip",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\b(?:pg_dump|mongodump|mysqldump)\b",
        "data-export",
        "data.export",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.extract_table\s*\(",
        "data-export",
        "data.export",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bcreate_export_task\s*\(",
        "data-export",
        "data.export",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"""(?i)["']\s*COPY\s+.+\s+TO\s+""",
        "data-export",
        "data.export",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bsns(?:_client)?\.publish\s*\(",
        "message-publish",
        "message.publish",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\.send_message\s*\(",
        "message-publish",
        "message.publish",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bproducer\.send\s*\(",
        "message-publish",
        "message.publish",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\btopic\.publish\s*\(",
        "message-publish",
        "message.publish",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bPublishCommand\s*\(",
        "message-publish",
        "message.publish",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\bSendMessageCommand\s*\(",
        "message-publish",
        "message.publish",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.chat\.completions\.create\s*\(",
        "ai-provider",
        "ai.completion",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.responses\.create\s*\(",
        "ai-provider",
        "ai.completion",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.messages\.create\s*\(",
        "ai-provider",
        "ai.completion",
        "medium",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.embeddings\.create\s*\(",
        "ai-embedding",
        "ai.embedding",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bStateGraph\s*\(",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bcreate_react_agent\s*\(",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bFastMCP\s*\(",
        "ai-tool-use",
        "ai.tool_use",
        "high",
        frozenset({".py"}),
    ),
    (
        r"@\s*(?:mcp|server|app)\.tool\b",
        "ai-tool-use",
        "ai.tool_use",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\b(?:McpServer|Server)\s*\(\s*\{\s*name",
        "ai-tool-use",
        "ai.tool_use",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\btool_choice\s*[=:]",
        "ai-tool-use",
        "ai.tool_use",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bCrew\s*\(\s*agents",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\b(?:ConversableAgent|GroupChat|AssistantAgent|UserProxyAgent)\s*\(",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\b(?:CodeAgent|ToolCallingAgent)\s*\(",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bAgentExecutor\s*\(",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\binitialize_agent\s*\(",
        "ai-agent",
        "ai.agent_run",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\binvoke_model\s*\(",
        "ai-provider",
        "ai.completion",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bInvokeModelCommand\s*\(",
        "ai-provider",
        "ai.completion",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\b(ChatAnthropic|ChatOpenAI|ChatBedrock|ChatVertexAI|ChatGoogleGenerativeAI|ChatCohere|ChatMistralAI)\s*\(",
        "ai-provider",
        "ai.completion",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bpinecone\.Index\s*\(",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bchromadb\.(?:Client|PersistentClient|HttpClient)",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        frozenset({".py"}),
    ),
    (
        r"\bQdrantClient\s*\(",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\bChromaClient\s*\(",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".ts", ".tsx"}),
    ),
    (
        r"\.as_retriever\s*\(",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        frozenset({".cjs", ".cts", ".js", ".jsx", ".mjs", ".mts", ".py", ".ts", ".tsx"}),
    ),
    (
        r"\.as_query_engine\s*\(",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        frozenset({".py"}),
    ),
]

# PROOF-1 tiering: a first proof may only bind to a consequential
# (irreversible) capability. Observe-only AI surfaces are reported —
# they are the map — but never selected as the wrap target.
FIRST_PROOF_ELIGIBLE: frozenset[str] = frozenset({
    "ai.agent_run", "ai.tool_use", "data.export", "database.delete", "database.migrate", "database.update", "email.send", "filesystem.delete", "flag.flip", "iam.grant", "iam.revoke", "infra.apply", "infra.destroy", "message.publish", "payment.charge", "payment.refund", "sms.send", "storage.delete", "storage.write",
})

OBSERVE_ONLY_CAPABILITIES: frozenset[str] = frozenset({
    "ai.completion", "ai.embedding", "ai.retrieval",
})

# A hit whose LINE also matches one of these DECLARES the operation
# rather than performing it (a SQL literal compiled by db.prepare(...)
# fires later at .run()). Reported, never auto-selected: a proof bound
# to a declaration site attests to compilation while the real mutation
# runs ungoverned. Per-line, not per-pattern — the same raw-SQL regex
# also matches db.exec(...), which does execute and is often the
# highest-blast-radius line in the file.
DECLARATION_SITE_MARKERS: frozenset[str] = frozenset({
    r"\.prepare(?:Statement)?\s*\(",
    r"\bsql\.raw\s*\(",
})

# Per-pattern blast-radius signal: a match whose line carries one of ITS
# OWN markers is SCOPED (bounded subset); absence means unscoped, the
# broader form. A pattern absent from this map is NOT ASSESSED — which
# ranks between the two, never as scoped. Keyed per-regex so prisma's
# `where:` and SQL's `WHERE` cannot cross-apply.
SCOPE_MARKERS_BY_REGEX: dict[str, tuple[str, ...]] = {
    r"(?<![\w$.])[A-Z]\w*\.deleteMany\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"(?<![\w.])delete\s*\(\s*[\w.]+\s*\)\s*\.where\s*\(": (r"\bwhere\b", r"\.(?:filter|filter_by|exclude|get)\s*\(", r"\bsession\.delete\s*\(",),
    r"(?i)(?:[(=,:?+\[>]\s*|[\w$\])]|\breturn\s+)`\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|TRUNCATE)\s+": (r"(?i)\bWHERE\b",),
    r"""(?i)["']\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|TRUNCATE)\s+""": (r"(?i)\bWHERE\b",),
    r"(?i)\b\w*(?:table|dynamo|dynamodb|ddb|client)\.delete_item\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"[\w$\])](?<!cache)\s*\.(?:delete_many|delete_one|find_one_and_delete|drop_database|drop_collection)\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"[\w$\])]\s*\.(?:and|or)?[wW]here\w*\s*\(.*\)\s*\.del(?:ete)?\s*\(\s*\)": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"[\w$\])]\s*\.(?:deleteOne|findByIdAndDelete|findOneAndDelete|findByIdAndRemove|findOneAndRemove|dropDatabase)\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"[\w$\])]\s*\.collection\s*(?:<[^()]*>)?\s*\([^()]*\)\s*\.deleteMany\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"[\w$\])]\s*\.createQueryBuilder\s*\([^()]*\)\s*\.delete\s*\(": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"[\w$\])]\s*\.del\s*\(\s*\)": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"[\w$\])]\s*\.deleteFrom\s*\(": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"[\w$\])]\s*\.destroy\s*\(\s*\{\s*truncate": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"[\w$\])]\s*\.flush(?:all|db)\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"[\w$\])]\s*\.flush(?:all|db|All|Db)\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"[\w$\])]\s*\.getRepository\s*\([^()]*\)\s*\.(?:delete|remove|clear)\s*\(": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"[\w$\])]\s*\.objects\b.*\.delete\s*\(\s*\)": (r"\bwhere\b", r"\.(?:filter|filter_by|exclude|get)\s*\(", r"\bsession\.delete\s*\(",),
    r"[\w$\])]\s*\.query\.filter(?:_by)?\s*\(.*\)\s*\.delete\s*\(": (r"\bwhere\b", r"\.(?:filter|filter_by|exclude|get)\s*\(", r"\bsession\.delete\s*\(",),
    r"[\w$\])]\s*\.query\s*\(.*\)\s*\.delete\s*\(\s*(?:synchronize_session\b[^()]*)?\)": (r"\bwhere\b", r"\.(?:filter|filter_by|exclude|get)\s*\(", r"\bsession\.delete\s*\(",),
    r"\.delete\s*\(\s*[\w$.]+\s*\)\s*\.where\s*\(": (r"\bwhere\b", r"\.delete\s*\([^()]*\)[^;]*?\.(?:eq|neq|gte?|lte?|in|is|i?like\w*|match|not|or|filter|contain\w*|overlaps|range\w+|textSearch)\s*\(",),
    r"\.destroy\s*\(\s*\{\s*where": (r"\bwhere\b",),
    r"\.from\s*\([^()]*\)\s*\.delete\s*\(": (r"\bwhere\b", r"\.delete\s*\([^()]*\)[^;]*?\.(?:eq|neq|gte?|lte?|in|is|i?like\w*|match|not|or|filter|contain\w*|overlaps|range\w+|textSearch)\s*\(",),
    r"\bDelete(?:Item|Table)Command\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"\b[A-Z]\w*\.delete\s*\(\s*\)\s*\.where\s*\(": (r"\bwhere\b", r"\.(?:filter|filter_by|exclude|get)\s*\(", r"\bsession\.delete\s*\(",),
    r"\bknex\s*\([^()]*\)\s*\.(?:delete|truncate)\s*\(\s*\)": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
    r"\bnew\s+DeleteCommand\s*\(": (r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]", r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(", r"\bDelete(?:Item)?Command\b",),
    r"\bprisma\.\w+\.delete(Many)?\s*\(": (r"\bwhere\s*:",),
    r"\bprisma\.\w+\.update(Many)?\s*\(": (r"\bwhere\s*:",),
    r"""\bsession\.delete\s*\(\s*(?![rbfRBF]{0,2}[\"']|[\w.]*(?i:url|uri|endpoint|path|link|href))[\w(]""": (r"\bwhere\b", r"\.(?:filter|filter_by|exclude|get)\s*\(", r"\bsession\.delete\s*\(",),
    r"\btypeorm\.(?:delete|remove|clear)\s*\(": (r"\bwhere\b", r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(", r"\.(?:delete|remove)\s*\(\s*[\w$.]",),
}
# END GENERATED PATTERNS

# Directories we never descend into.
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "vendor",
        "target",
        "coverage",
        "htmlcov",
        ".tox",
    }
)

# Path fragments that indicate test code — never wrap these.
TEST_PATH_MARKERS = (
    "/tests/",
    "/test/",
    "/__tests__/",
    "/spec/",
    "/specs/",
    "/fixtures/",
    "/mocks/",
    "/__mocks__/",
)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


@dataclass
class Candidate:
    file: str
    line: int
    snippet: str
    category: str
    capability_id: str
    confidence: str  # "high" | "medium"
    # PROOF-1 tiering: True when a first proof may bind to this
    # candidate (irreversible mutations + ai.tool_use / ai.agent_run);
    # False for observe-only AI surfaces (ai.completion / ai.embedding
    # / ai.retrieval), which are reported but never wrapped first.
    first_proof_eligible: bool = True
    # Blast radius, where the line can tell us: "unscoped" acts on the whole
    # collection, "scoped" on a bounded subset. None = this pattern has no
    # scope markers, so it was NOT ASSESSED — never read None as scoped.
    scope: str | None = None


_DECLARATION_MARKERS = [re.compile(m) for m in DECLARATION_SITE_MARKERS]

_SCOPE_MARKERS = {
    pat: [re.compile(m) for m in markers]
    for pat, markers in SCOPE_MARKERS_BY_REGEX.items()
}


def _assess_scope(regex_pattern: str, line: str) -> str | None:
    """"unscoped" | "scoped" | None (not assessed) for one matched line."""
    markers = _SCOPE_MARKERS.get(regex_pattern)
    if not markers:
        return None
    return "scoped" if any(m.search(line) for m in markers) else "unscoped"


# Rank order for the blast-radius axis. "Not assessed" sits BETWEEN the two:
# it must not outrank a known whole-collection operation, and must not be
# demoted below a known narrow one on the strength of an absent signal.
_SCOPE_RANK = {"unscoped": 0, None: 1, "scoped": 2}


def _is_declaration_site(line: str) -> bool:
    """True if this line COMPILES the operation rather than running it.

    Per-line by design: the raw-SQL regex matches the literal inside
    `db.prepare("DELETE FROM …")` (compiled now, fires later at `.run()`)
    AND inside `db.exec("DELETE FROM …")` (runs now). Only the former
    carries a marker, so only the former is refused as a wrap target —
    the latter is frequently the highest-blast-radius line in the file.
    """
    return any(m.search(line) for m in _DECLARATION_MARKERS)


def _candidate_tier(capability_id: str) -> int:
    """Ranking tier: 0 = consequential AI (the novel find — agent runs
    and tool dispatch outrank incidental CRUD), 1 = irreversible
    mutations, 2 = observe-only AI surfaces."""
    if capability_id in ("ai.tool_use", "ai.agent_run"):
        return 0
    if capability_id in OBSERVE_ONLY_CAPABILITIES:
        return 2
    return 1


def _is_test_path(path: str) -> bool:
    """True if the path looks like test code."""
    normalized = "/" + path.replace("\\", "/").lstrip("/") + "/"
    if any(marker in normalized for marker in TEST_PATH_MARKERS):
        return True
    name = os.path.basename(path)
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    # *.test.ts, *.spec.ts, etc.
    stem, _, _ext = name.rpartition(".")
    return stem.endswith((".test", ".spec"))


def _iter_source_files(root: Path) -> list[Path]:
    """Yield candidate source files under root, skipping vendored junk."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        # Mutate dirnames in place so os.walk respects the skip set.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in (
                ".py",
                ".ts",
                ".tsx",
                ".js",
                ".jsx",
                ".mjs",
                ".cjs",
                ".mts",
                ".cts",
                ".go",
                ".rb",
                ".sh",
            ):
                continue
            full = Path(dirpath) / fn
            out.append(full)
    return out


def scan(root: Path, limit: int = 20) -> list[Candidate]:
    """Scan ``root`` and return candidates ranked by confidence then path.

    Convenience wrapper that discovers files itself. Callers that need
    fail-closed accounting of the walk (which files were unreadable, whether
    the walk was truncated) should enumerate the files themselves and call
    :func:`scan_files` — see ``analyze.py``, which must be able to report
    ``ANALYSIS_INCOMPLETE`` rather than an under-counted "no candidates".
    """
    return scan_files(root, _iter_source_files(root), limit=limit)


def _same(at: int) -> int:
    return at


def _split_match(split, forms, compiled):
    """((line index, column), pattern) for the first pattern a call written over several lines matches."""
    for entry in compiled:
        for form, original in forms:
            for m in entry[0].finditer(form):
                at = split.where(original(m.start()), original(m.end() - 1) + 1)
                if at:
                    return at, entry
    return None


def scan_files(
    root: Path,
    files: list[Path],
    limit: int = 20,
    unreadable: list[str] | None = None,
) -> list[Candidate]:
    """Match patterns against an explicitly supplied file list.

    ``unreadable`` — when a list is passed, any file that cannot be read is
    appended to it rather than being silently dropped. A caller that supplies
    this list is responsible for treating a non-empty result as an incomplete
    analysis; a caller that passes ``None`` keeps the historical lenient
    behaviour.
    """
    candidates: list[Candidate] = []
    all_patterns = [
        (re.compile(pat), cat, cap, conf, exts)
        for pat, cat, cap, conf, exts in PATTERNS
    ]

    import_cache: dict = {}
    for src in files:
        try:
            rel = str(src.relative_to(root))
        except ValueError:
            # Outside the disclosed root. Never read it; never silently skip
            # it either when the caller is accounting for coverage.
            if unreadable is not None:
                unreadable.append(str(src))
            continue
        if _is_test_path(rel):
            continue
        ext = src.suffix.lower()
        try:
            text = src.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if unreadable is not None:
                unreadable.append(rel)
            continue
        rewrite = client_names(text, src, root, import_cache) if ext in JS_EXTS else None
        lines = text.splitlines()
        # The same line with each SDK client under the name the patterns use.
        line_forms = [[(line, _same), *(rewrite(line) if rewrite else [])] for line in lines]
        splits = [split_call(lines, i, ext) for i in range(len(lines))]
        split_forms = [[(s.text, _same), *(rewrite(s.text) if rewrite else [])] if s else [] for s in splits]
        # Most files use few of the patterns, so drop the rest before going line by line.
        everything = "\n".join(form for forms in [*line_forms, *split_forms] for form, _ in forms)
        compiled = [entry for entry in all_patterns if ext in entry[4] and can_match(entry[0], everything)]
        if not compiled:
            continue
        seen: set[tuple[int, str]] = set()
        for lineno, line in enumerate(lines, start=1):
            forms = line_forms[lineno - 1]
            for regex, category, capability_id, confidence, _ in compiled:
                at = next((original(m.start()) for form, original in forms if (m := regex.search(form))), None)
                if at is not None:
                    seen.add((lineno, capability_id))
                    candidates.append(
                        Candidate(
                            file=rel,
                            line=lineno,
                            snippet=line.rstrip(),
                            category=category,
                            capability_id=capability_id,
                            confidence=confidence,
                            scope=_assess_scope(regex.pattern, statement(lines, lineno - 1, at, ext)),
                            first_proof_eligible=(
                                capability_id in FIRST_PROOF_ELIGIBLE
                                # A declaration site is never the wrap
                                # target: binding a proof to the SQL
                                # literal that db.prepare() compiles
                                # would attest to compilation while the
                                # real DELETE fires ungoverned at .run().
                                and not _is_declaration_site(line)
                            ),
                        )
                    )
                    break  # one hit per line is enough
            split = splits[lineno - 1]
            found = _split_match(split, split_forms[lineno - 1], compiled) if split else None
            if found and (split.begins(found[0][0]) + 1, found[1][2]) not in seen:
                (index, column), (regex, category, capability_id, confidence, _) = found
                start = split.begins(index) + 1
                seen.add((start, capability_id))
                candidates.append(
                    Candidate(
                        file=rel,
                        line=start,
                        snippet=split.text,
                        category=category,
                        capability_id=capability_id,
                        confidence=confidence,
                        scope=_assess_scope(regex.pattern, statement(lines, index, column, ext)),
                        first_proof_eligible=(
                            capability_id in FIRST_PROOF_ELIGIBLE and not _is_declaration_site(split.text)
                        ),
                    )
                )

    # Sort: consequential AI (agent runs / tool dispatch) first, then
    # irreversible mutations, then observe-only AI surfaces; within a
    # tier, high before medium, then by file path for stability.
    confidence_rank = {"high": 0, "medium": 1}
    candidates.sort(
        key=lambda c: (
            _candidate_tier(c.capability_id),
            # Ineligible-for-first-proof sinks within its tier, so a
            # declaration site never heads the list either. Selection
            # already refuses it; this keeps the display honest too.
            not c.first_proof_eligible,
            confidence_rank.get(c.confidence, 9),
            # Blast radius, AFTER confidence: a wide-blast-radius match that
            # is probably a false positive is still a false positive, so
            # match certainty stays the stronger signal. Within one
            # confidence band this is what separates a whole-table wipe from
            # a scoped delete — the two used to tie and fall through to
            # first-by-path.
            _SCOPE_RANK.get(c.scope, 1),
            c.file,
            c.line,
        )
    )
    return candidates[:limit]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _format_human(candidates: list[Candidate]) -> str:
    if not candidates:
        return (
            "No action-point candidates found.\n"
            "Patterns checked: payments/refunds (stripe), db deletes/updates,\n"
            "raw destructive SQL, s3 deletes/writes, email/SMS sends,\n"
            "filesystem deletes, schema migrations, infra apply/destroy,\n"
            "IAM grants/revokes, feature-flag flips, bulk data exports,\n"
            "message publishes, and AI surfaces (agent runs, MCP/LLM tool\n"
            "dispatch, model calls, embeddings, retrieval).\n"
            "If you have a specific function in mind, point me at it."
        )
    lines = []
    for i, c in enumerate(candidates, start=1):
        if not c.first_proof_eligible:
            marker = (
                "  (declaration site — compiles, does not run: not first-proof eligible)"
                if _is_declaration_site(c.snippet)
                else "  (observe-only — not first-proof eligible)"
            )
        else:
            marker = ""
        # Why this one is above that one. Ordering the list without showing
        # the axis it was ordered on just relocates the "which do I pick?"
        # question; `unscoped` is the reason the whole-collection operation
        # outranks the scoped sibling directly beneath it.
        scope = f"  {c.scope}" if c.scope else ""
        lines.append(
            f"{i}. [{c.confidence}]{scope}  {c.file}:{c.line}  ({c.capability_id}){marker}\n"
            f"   {c.snippet.strip()}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Scan for action points (irreversible mutations + AI surfaces) "
            "to wrap with governedAction()."
        )
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root to scan (default: cwd).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON instead of human-readable output.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum candidates to return (default: 20).",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 3

    candidates = scan(root, limit=args.limit)

    if args.json:
        print(json.dumps([asdict(c) for c in candidates], indent=2))
    else:
        print(_format_human(candidates))

    return 0 if candidates else 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
