"""Action-point scanner: inventory all governance-relevant call sites.

A superset of the ``/strix-wire`` skill scanner. The skill scanner is
scoped to *one* irreversible mutation per run (it wraps the candidate
with ``governedAction()``). This module is the audit surface: it walks
the tree and surfaces **every** action point — mutations *and* AI
surfaces — so an operator can see what's already governed, what isn't,
and which capability IDs they need to map.

Two pattern families:

* **Mutation patterns** — irreversible side-effects on the outside
  world (payments, deletes, sends, schema migrations). Same scope as the
  /strix-wire skill scanner; the patterns are duplicated here so the
  installed package does not depend on the ``.claude/`` directory.

* **AI patterns** — call sites where an LLM or agent loop is invoked,
  where a tool/function is registered for model-driven invocation, or
  where retrieval is performed against a vector store. These are the
  high-leverage governance points in AI applications; the side-effects
  *driven* by these calls are caught by the mutation patterns above,
  but the model-call layer itself is governance-relevant for budget,
  prompt-injection, and provenance reasons.

Usage:

    from solo_builder.action_scanner import scan
    candidates = scan(repo_root, include_ai=True)

Standalone CLI form:

    python -m solo_builder.action_scanner --root . --include-ai --json
"""

from __future__ import annotations

import argparse
import ast
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

try:  # installed package
    from solo_builder.js_receivers import can_match, client_names, split_call, statement, unidentified_calls
except ImportError:  # vendored standalone (plugin scripts/_vendor/)
    from js_receivers import (  # type: ignore
        can_match,
        client_names,
        split_call,
        statement,
        unidentified_calls,
    )

# ---------------------------------------------------------------------------
# Pattern tables
# ---------------------------------------------------------------------------

# Language extension shortcuts.
_PY = frozenset({".py"})
_JS = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
_JS_PY = _PY | _JS
_GO = frozenset({".go"})
_JAVA = frozenset({".java"})

# Each pattern: (regex, kind, category, capability_id, confidence, languages)
# - kind: "mutation" | "ai"
# - confidence: "high" | "medium"


MUTATION_PATTERNS: list[tuple[str, str, str, str, str, frozenset[str]]] = [
    # ── Payments — Stripe ────────────────────────────────────────────────
    # Refund patterns precede the generic `stripe.<x>.create` catch-all:
    # the scanner stops at the first matching pattern per line, so a
    # refund line must classify as payment.refund, not payment.charge.
    (r"\bstripe\.Refund\.create\s*\(", "mutation", "payments", "payment.refund", "high", _PY),
    (r"\bstripe\.refunds\.create\s*\(", "mutation", "payments", "payment.refund", "high", _JS),
    (r"\bstripe\.\w+\.create\s*\(", "mutation", "payments", "payment.charge", "high", _JS_PY),
    (r"\bstripe\.Charge\.create\s*\(", "mutation", "payments", "payment.charge", "high", _PY),
    (r"\bstripe\.charges\.create\s*\(", "mutation", "payments", "payment.charge", "high", _JS),
    (r"\bstripe\.PaymentIntent\.create\s*\(", "mutation", "payments", "payment.charge", "high", _PY),
    (r"\bstripe\.paymentIntents\.create\s*\(", "mutation", "payments", "payment.charge", "high", _JS),
    # ── Database deletes — Prisma / ORMs ─────────────────────────────────
    (r"\bprisma\.\w+\.delete(Many)?\s*\(", "mutation", "db-delete", "database.delete", "high", _JS),
    (r"\bprisma\.\w+\.update(Many)?\s*\(", "mutation", "db-update", "database.update", "medium", _JS),
    (
        r"""(?ix)        # raw SQL DELETE / DROP / TRUNCATE — quoted literal
        ["']\s*
        (?: DELETE\s+FROM | DROP\s+TABLE | TRUNCATE\s+TABLE | TRUNCATE )
        \s+
        """,
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS_PY | _GO | _JAVA | frozenset({".rb"}),
    ),
    # SQL in backticks. They also quote SQL in comments, so only one in code position counts.
    (
        r"(?i)(?:[(=,:?+\[>]\s*|[\w$\])]|\breturn\s+)`\s*(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|TRUNCATE)\s+",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS | _GO,
    ),
    # Supabase and Drizzle.
    (r"\.from\s*\([^()]*\)\s*\.delete\s*\(", "mutation", "db-delete", "database.delete", "high", _JS),
    (r"\.delete\s*\(\s*[\w$.]+\s*\)\s*\.where\s*\(", "mutation", "db-delete", "database.delete", "high", _JS),
    (r"\.destroy\s*\(\s*\{\s*where", "mutation", "db-delete", "database.delete", "high", _JS),
    # Knex, Kysely, TypeORM, Sequelize, MongoDB, DynamoDB, Redis, SQLAlchemy, Django, Peewee.
    (
        r"[\w$\])]\s*\.(?:and|or)?[wW]here\w*\s*\(.*\)\s*\.del(?:ete)?\s*\(\s*\)",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.deleteFrom\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.del\s*\(\s*\)",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"\bknex\s*\([^()]*\)\s*\.(?:delete|truncate)\s*\(\s*\)",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"\btypeorm\.(?:delete|remove|clear)\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.getRepository\s*\([^()]*\)\s*\.(?:delete|remove|clear)\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.createQueryBuilder\s*\([^()]*\)\s*\.delete\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.destroy\s*\(\s*\{\s*truncate",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.(?:deleteOne|findByIdAndDelete|findOneAndDelete|findByIdAndRemove|findOneAndRemove|dropDatabase)\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.collection\s*(?:<[^()]*>)?\s*\([^()]*\)\s*\.deleteMany\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"(?<![\w$.])[A-Z]\w*\.deleteMany\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"\bDelete(?:Item|Table)Command\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"\bnew\s+DeleteCommand\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])]\s*\.flush(?:all|db|All|Db)\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _JS,
    ),
    (
        r"[\w$\])](?<!cache)\s*\.(?:delete_many|delete_one|find_one_and_delete|drop_database|drop_collection)\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"(?i)\b\w*(?:table|dynamo|dynamodb|ddb|client)\.delete_item\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"[\w$\])]\s*\.flush(?:all|db)\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"\bsession\.delete\s*\(\s*(?![rbfRBF]{0,2}[\"']|[\w.]*(?i:url|uri|endpoint|path|link|href))[\w(]",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"(?<![\w.])delete\s*\(\s*[\w.]+\s*\)\s*\.where\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"[\w$\])]\s*\.query\s*\(.*\)\s*\.delete\s*\(\s*(?:synchronize_session\b[^()]*)?\)",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"[\w$\])]\s*\.query\.filter(?:_by)?\s*\(.*\)\s*\.delete\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"[\w$\])]\s*\.objects\b.*\.delete\s*\(\s*\)",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    (
        r"\b[A-Z]\w*\.delete\s*\(\s*\)\s*\.where\s*\(",
        "mutation",
        "db-delete",
        "database.delete",
        "high",
        _PY,
    ),
    # ── S3 / object storage ──────────────────────────────────────────────
    (r"\.delete_object\s*\(", "mutation", "s3-delete", "storage.delete", "high", _PY),
    (r"\bDeleteObjects?Command\s*\(", "mutation", "s3-delete", "storage.delete", "high", _JS),
    (r"\.deleteObjects?\s*\(", "mutation", "s3-delete", "storage.delete", "high", _JS),
    (r"\.put_object\s*\(", "mutation", "s3-write", "storage.write", "medium", _PY),
    # Go and Java, matching what `solo strix-wire wrap` can rewrite. A wrapped Go
    # call passes the function by name (`os.RemoveAll, dir`), hence `[(,]`. The
    # Stripe packages are matched by their conventional names, hence "medium".
    (r"\brefund\.New\s*[(,]", "mutation", "payments", "payment.refund", "medium", _GO),
    (r"\b(?:charge|paymentintent)\.New\s*[(,]", "mutation", "payments", "payment.charge", "medium", _GO),
    (r"\bRefund\.create\s*\(", "mutation", "payments", "payment.refund", "medium", _JAVA),
    (r"\b(?:Charge|PaymentIntent)\.create\s*\(", "mutation", "payments", "payment.charge", "medium", _JAVA),
    (r"\bPutObjectCommand\s*\(", "mutation", "s3-write", "storage.write", "medium", _JS),
    # ── Email / SMS sends ────────────────────────────────────────────────
    (r"\bsendgrid\.[A-Za-z_]*[Ss]end[A-Za-z_]*\s*\(", "mutation", "email-send", "email.send", "high", _JS_PY),
    (r"\bSendGridAPIClient\b", "mutation", "email-send", "email.send", "medium", _PY),
    (r"\bnodemailer\b[^\n]{0,80}\.sendMail\s*\(", "mutation", "email-send", "email.send", "high", _JS),
    (r"\btwilio[^\n]{0,80}\.messages\.create\s*\(", "mutation", "sms-send", "sms.send", "high", _JS_PY),
    # ── Filesystem deletes ───────────────────────────────────────────────
    (
        r"\b(os\.remove|os\.unlink|shutil\.rmtree)\s*\(",
        "mutation",
        "file-delete",
        "filesystem.delete",
        "medium",
        _PY,
    ),
    (
        r"\bfs\.(unlink|rm|unlinkSync|rmSync)\s*\(",
        "mutation",
        "file-delete",
        "filesystem.delete",
        "medium",
        _JS,
    ),
    (r"\bos\.Remove(?:All)?\s*[(,]", "mutation", "file-delete", "filesystem.delete", "medium", _GO),
    (r"\bFiles\.delete(?:IfExists)?\s*\(", "mutation", "file-delete", "filesystem.delete", "medium", _JAVA),
    # ── Schema migrations ────────────────────────────────────────────────
    (
        # Real Alembic migration scripts conventionally do
        # `from alembic import op` then call the bare `op.drop_table(...)`
        # form — not the fully-qualified `alembic.op.drop_table(...)`.
        # The qualified prefix is optional so the common idiom is caught,
        # matching the semgrep rule's own pattern-either (both forms).
        # `\b` before `op` is load-bearing — without it this matches `op.`
        # as a bare substring of any longer identifier ending in "op"
        # (`loop.create_task(...)`, `shop.create_order(...)`, asyncio's
        # `loop.create_task`/`create_future` idioms, etc.).
        r"(?i)(?:alembic\.)?\bop\.(drop_|alter_|create_)",
        "mutation",
        "schema-migration",
        "database.migrate",
        "high",
        _PY,
    ),
    (
        r"(?i)\bprisma migrate (deploy|reset)\b",
        "mutation",
        "schema-migration",
        "database.migrate",
        "high",
        frozenset({".sh", ".ts", ".js"}),
    ),
    # ── Frontier families (GSD-1 Phase 2) ────────────────────────────────
    # Infrastructure changes.
    (
        r"\bterraform\s+destroy\b",
        "mutation",
        "infra-destroy",
        "infra.destroy",
        "high",
        _JS_PY | frozenset({".sh"}),
    ),
    (
        r"\bpulumi\s+destroy\b",
        "mutation",
        "infra-destroy",
        "infra.destroy",
        "high",
        _JS_PY | frozenset({".sh"}),
    ),
    (
        r"\bkubectl\s+delete\b",
        "mutation",
        "infra-destroy",
        "infra.destroy",
        "high",
        _JS_PY | frozenset({".sh"}),
    ),
    (r"\.terminate_instances\s*\(", "mutation", "infra-destroy", "infra.destroy", "high", _JS_PY),
    (r"\.delete_stack\s*\(", "mutation", "infra-destroy", "infra.destroy", "high", _JS_PY),
    (r"\bterraform\s+apply\b", "mutation", "infra-apply", "infra.apply", "high", _JS_PY | frozenset({".sh"})),
    (r"\bpulumi\s+up\b", "mutation", "infra-apply", "infra.apply", "high", _JS_PY | frozenset({".sh"})),
    (r"\bkubectl\s+apply\b", "mutation", "infra-apply", "infra.apply", "high", _JS_PY | frozenset({".sh"})),
    # IAM privilege changes.
    (
        r"\.(?:attach_role_policy|attach_user_policy|put_user_policy|put_role_policy|create_access_key|add_user_to_group)\s*\(",
        "mutation",
        "iam-grant",
        "iam.grant",
        "high",
        _PY,
    ),
    (
        r"\b(?:AttachRolePolicyCommand|AttachUserPolicyCommand|PutUserPolicyCommand|CreateAccessKeyCommand)\s*\(",
        "mutation",
        "iam-grant",
        "iam.grant",
        "high",
        _JS,
    ),
    (
        r"\.(?:detach_role_policy|detach_user_policy|delete_role_policy|delete_access_key)\s*\(",
        "mutation",
        "iam-revoke",
        "iam.revoke",
        "high",
        _PY,
    ),
    (
        r"\b(?:DetachRolePolicyCommand|DeleteAccessKeyCommand)\s*\(",
        "mutation",
        "iam-revoke",
        "iam.revoke",
        "high",
        _JS,
    ),
    # Feature-flag flips.
    (r"\.(?:enable|disable)_feature_flag\s*\(", "mutation", "flag-flip", "flag.flip", "medium", _JS_PY),
    (
        r"\bfeature_?[Ff]lags?\.(?:update|toggle|enable|disable|set)\w*\s*\(",
        "mutation",
        "flag-flip",
        "flag.flip",
        "medium",
        _JS_PY,
    ),
    (r"/api/v2/flags", "mutation", "flag-flip", "flag.flip", "medium", _JS_PY),
    # Bulk data export.
    (
        r"\b(?:pg_dump|mongodump|mysqldump)\b",
        "mutation",
        "data-export",
        "data.export",
        "high",
        _JS_PY | frozenset({".sh"}),
    ),
    (r"\.extract_table\s*\(", "mutation", "data-export", "data.export", "high", _JS_PY),
    (r"\bcreate_export_task\s*\(", "mutation", "data-export", "data.export", "high", _JS_PY),
    (
        r"""(?i)["']\s*COPY\s+.+\s+TO\s+""",
        "mutation",
        "data-export",
        "data.export",
        "high",
        _JS_PY,
    ),
    # Message publishing.
    (r"\bsns(?:_client)?\.publish\s*\(", "mutation", "message-publish", "message.publish", "high", _PY),
    (r"\.send_message\s*\(", "mutation", "message-publish", "message.publish", "high", _PY),
    (r"\bproducer\.send\s*\(", "mutation", "message-publish", "message.publish", "high", _JS_PY),
    (r"\btopic\.publish\s*\(", "mutation", "message-publish", "message.publish", "high", _JS_PY),
    (
        r"\b(?:PublishCommand|SendMessageCommand)\s*\(",
        "mutation",
        "message-publish",
        "message.publish",
        "high",
        _JS,
    ),
]


AI_PATTERNS: list[tuple[str, str, str, str, str, frozenset[str]]] = [
    # ── Provider call sites ──────────────────────────────────────────────
    # OpenAI chat completions — unambiguous shape.
    (r"\.chat\.completions\.create\s*\(", "ai", "ai-provider", "ai.completion", "high", _JS_PY),
    # OpenAI Responses API.
    (r"\.responses\.create\s*\(", "ai", "ai-provider", "ai.completion", "high", _JS_PY),
    # Embeddings (OpenAI, Cohere, Voyage all use this shape).
    (r"\.embeddings\.create\s*\(", "ai", "ai-embedding", "ai.embedding", "high", _JS_PY),
    # Anthropic messages — Twilio uses the same suffix; the Twilio
    # pattern above is matched first (it requires `twilio` on the line)
    # so this fires for the remaining cases. Marked medium for safety.
    (r"\.messages\.create\s*\(", "ai", "ai-provider", "ai.completion", "medium", _JS_PY),
    # Bedrock InvokeModel.
    (r"\binvoke_model\s*\(", "ai", "ai-provider", "ai.completion", "high", _PY),
    (r"\bInvokeModelCommand\s*\(", "ai", "ai-provider", "ai.completion", "high", _JS),
    # Vertex / Gemini.
    (r"\bgenerative_models\.GenerativeModel\s*\(", "ai", "ai-provider", "ai.completion", "high", _PY),
    (r"\bgenAI\.getGenerativeModel\s*\(", "ai", "ai-provider", "ai.completion", "high", _JS),
    # LangChain chat-model constructors — high signal of provider use.
    (
        r"\b(ChatAnthropic|ChatOpenAI|ChatBedrock|ChatVertexAI|ChatGoogleGenerativeAI|ChatCohere|ChatMistralAI)\s*\(",
        "ai",
        "ai-provider",
        "ai.completion",
        "high",
        _JS_PY,
    ),
    # Provider SDK imports — medium because import alone isn't a call.
    (r"^\s*(?:from\s+anthropic\b|import\s+anthropic\b)", "ai", "ai-provider", "ai.completion", "medium", _PY),
    (r"^\s*(?:from\s+openai\b|import\s+openai\b)", "ai", "ai-provider", "ai.completion", "medium", _PY),
    (r"from\s+['\"]@anthropic-ai/sdk['\"]", "ai", "ai-provider", "ai.completion", "medium", _JS),
    (r"^\s*import\s+[^;\n]*\bfrom\s+['\"]openai['\"]", "ai", "ai-provider", "ai.completion", "medium", _JS),
    # ── Tool use / function calling ──────────────────────────────────────
    # MCP server tool decorators.
    (r"@\s*(?:mcp|server|app)\.tool\b", "ai", "ai-tool-use", "ai.tool_use", "high", _PY),
    # FastMCP / MCP Server constructor.
    (r"\b(?:FastMCP|McpServer|Server)\s*\(\s*\{?\s*name", "ai", "ai-tool-use", "ai.tool_use", "high", _JS_PY),
    (r"\bFastMCP\s*\(", "ai", "ai-tool-use", "ai.tool_use", "high", _PY),
    # tool_choice argument — strong AI signal.
    (r"\btool_choice\s*[=:]", "ai", "ai-tool-use", "ai.tool_use", "high", _JS_PY),
    # strix: allow capability=ai.tool_use reason="pattern definition for tools= kwarg detection; this comment describes the regex, it is not actual tool usage"
    # tools= [list] kwarg on call line (Anthropic / OpenAI function calling).
    (r"\btools\s*=\s*\[", "ai", "ai-tool-use", "ai.tool_use", "medium", _PY),
    (r"\btools:\s*\[", "ai", "ai-tool-use", "ai.tool_use", "medium", _JS),
    # @tool decorator (LangChain / smolagents).
    (r"^\s*@tool\b", "ai", "ai-tool-use", "ai.tool_use", "medium", _PY),
    # ── Agent frameworks ─────────────────────────────────────────────────
    # LangGraph.
    (r"\bStateGraph\s*\(", "ai", "ai-agent", "ai.agent_run", "high", _JS_PY),
    (r"\bcreate_react_agent\s*\(", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    (r"^\s*from\s+langgraph\b", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    # CrewAI.
    (r"^\s*from\s+crewai\b", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    (r"\bCrew\s*\(\s*agents", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    # AutoGen.
    (r"^\s*from\s+autogen\b", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    (
        r"\b(?:ConversableAgent|GroupChat|AssistantAgent|UserProxyAgent)\s*\(",
        "ai",
        "ai-agent",
        "ai.agent_run",
        "high",
        _PY,
    ),
    # smolagents.
    (r"^\s*from\s+smolagents\b", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    (r"\b(?:CodeAgent|ToolCallingAgent)\s*\(", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    # LlamaIndex agents.
    (
        r"\b(?:ReActAgent|OpenAIAgent|FunctionCallingAgentWorker)\s*\(",
        "ai",
        "ai-agent",
        "ai.agent_run",
        "high",
        _PY,
    ),
    # LangChain AgentExecutor.
    (r"\bAgentExecutor\s*\(", "ai", "ai-agent", "ai.agent_run", "high", _JS_PY),
    (r"\binitialize_agent\s*\(", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    # Anthropic Agent SDK (managed agents).
    (r"@anthropic-ai/agent-sdk", "ai", "ai-agent", "ai.agent_run", "high", _JS),
    (r"^\s*from\s+claude_agent_sdk\b", "ai", "ai-agent", "ai.agent_run", "high", _PY),
    # ── RAG / retrieval ──────────────────────────────────────────────────
    # Pinecone.
    (r"\bpinecone\.Index\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _PY),
    (r"^\s*from\s+pinecone\b", "ai", "ai-retrieval", "ai.retrieval", "medium", _PY),
    (r"\bPinecone\s*\(\s*\{?\s*apiKey", "ai", "ai-retrieval", "ai.retrieval", "high", _JS),
    # Chroma.
    (
        r"\bchromadb\.(?:Client|PersistentClient|HttpClient)",
        "ai",
        "ai-retrieval",
        "ai.retrieval",
        "high",
        _PY,
    ),
    (r"\bChromaClient\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _JS),
    # Weaviate.
    (r"\bweaviate\.(?:Client|connect_to_\w+)", "ai", "ai-retrieval", "ai.retrieval", "high", _PY),
    (r"\bweaviate\.client\.Client\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _JS),
    # Qdrant.
    (r"\bQdrantClient\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _JS_PY),
    # FAISS.
    (r"\bfaiss\.(?:IndexFlat|read_index|write_index)", "ai", "ai-retrieval", "ai.retrieval", "high", _PY),
    # LangChain retriever / vectorstore.
    (r"\.as_retriever\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _JS_PY),
    (r"\bVectorStoreRetriever\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _JS_PY),
    # LlamaIndex query engine / retriever.
    (r"\.as_query_engine\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _PY),
    (r"\bVectorStoreIndex\.from_documents\s*\(", "ai", "ai-retrieval", "ai.retrieval", "high", _PY),
]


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

# Source extensions the scanner reads.
_SOURCE_EXTS = (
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
    ".java",
    ".rb",
    ".sh",
)

# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


@dataclass
class Candidate:
    file: str
    line: int
    snippet: str
    kind: str  # "mutation" | "ai"
    category: str
    capability_id: str
    confidence: str  # "high" | "medium"
    governed: bool = False  # Back-compat: True only when governance_status == "GOVERNED"
    governance_status: str = "OPEN"  # "GOVERNED" | "OPEN" | "UNRESOLVED"
    # Document-store write verb (set | update | delete | create) as written at the
    # call site. Recorded, never used to choose capability_id or severity: that
    # mapping is an owner decision (see the verb-fix PR). None for non-doc sites.
    verb: str | None = None
    # ── Spine fields (policy + opt-out + SARIF) ────────────────────────
    # SARIF severity decided by the active ``Policy``. The capability_id
    # → severity mapping is the contract every downstream tool (Code
    # Scanning, Sonar, Snyk, Qodana) consumes.
    severity: str = "note"  # "error" | "warning" | "note"
    # True if a ``# strix: allow ...`` directive on the same or previous
    # line opted this candidate out. ``suppressed_reason`` carries the
    # operator's stated justification. Suppressed candidates are kept in
    # the candidate list (so they show up in SARIF as ``suppressions``)
    # but are excluded from ``--fail-on-open`` checks.
    suppressed: bool = False
    suppressed_reason: str | None = None
    # "unscoped" (acts on the whole collection) | "scoped" (bounded subset)
    # | None (this category carries no scope markers — NOT ASSESSED, which
    # is never to be read as scoped). See SCOPE_MARKERS_BY_CATEGORY.
    scope: str | None = None


@dataclass
class ScanSummary:
    candidates: list[Candidate] = field(default_factory=list)
    by_kind: dict[str, int] = field(default_factory=dict)
    by_category: dict[str, int] = field(default_factory=dict)
    by_capability: dict[str, int] = field(default_factory=dict)
    by_severity: dict[str, int] = field(default_factory=dict)
    governed_count: int = 0
    ungoverned_count: int = 0
    suppressed_count: int = 0
    unresolved_count: int = 0
    # ``governed`` + ``suppressed`` together = "not blocking." Pre-computed
    # so downstream consumers don't reimplement the arithmetic.
    blocking_count: int = 0  # ungoverned, unsuppressed, severity == "error"


# Wrapper names are only hints. A name that merely looks trusted is never
# enough to mark a candidate GOVERNED: the import must resolve to the exact
# shipped helper bytes and the imported symbol must remain unshadowed.
_GOVERNED_CALL_RE = re.compile(r"\bgoverned(?:_action|Action)\s*\(")

# Git-blob identities of the reviewed hosted helpers. The customer-side helper
# is copied byte-for-byte by Strix Wire. If a local shim changes even one byte,
# the scanner cannot establish wrapper identity and reports UNRESOLVED.
_APPROVED_PY_WRAPPER_BLOB_SHA1 = "d3d1e4d4f2d7a739324c9b932485f5e59efcf20f"
_APPROVED_TS_WRAPPER_BLOB_SHA1 = "4dc0d1ad044682d9d932b092b6f0db5dcb0ba372"
# The runtimes `solo strix-wire wrap` copies into a Go or Java repository, by path
# from the module or source root. Held to analyzers/runtime/ by a test.
_APPROVED_GO_RUNTIME = {
    "internal/strixwire/strixwire.go": "a7d3bc6dc7f360698889a5afc556388394e4fea1",
    "internal/strixwire/site.go": "db1f3cbe7b9bd08c4c375f28062dde3ddba8d578",
}
_APPROVED_JAVA_RUNTIME = {"strixwire/Strix.java": "8fc034109052f14ea458e75dcf7369859cc7e94f"}
_GO_WRAP_RE = re.compile(r"\bstrixwire\.(?:Path|Write|Exec|ExecContext|One)\s*\(")
_JAVA_WRAP_RE = re.compile(r"\bstrixwire\.Strix\.(?:run|call)\s*\(")
_JS_TS_EXTS = _JS


def _git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _approved_local_module(root: Path, rel_path: str, specifier: str, expected_sha: str) -> bool:
    """Resolve one local import and require byte identity with the reviewed helper.

    This deliberately does not import or execute customer code. Installed or
    otherwise non-local modules are UNRESOLVED rather than trusted by name.
    """
    source = root / rel_path
    candidates: list[Path] = []
    if specifier == "strix_wire":
        candidates.extend([source.parent / "strix_wire.py", root / "strix_wire.py"])
    elif specifier.startswith("."):
        base = source.parent / specifier
        if base.suffix:
            candidates.append(base)
        else:
            candidates.extend(
                [
                    base.with_suffix(".ts"),
                    base.with_suffix(".tsx"),
                    base.with_suffix(".js"),
                    base.with_suffix(".mjs"),
                    base / "index.ts",
                    base / "index.js",
                ]
            )
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            root_resolved = root.resolve()
            if resolved != root_resolved and root_resolved not in resolved.parents:
                continue
            data = resolved.read_bytes()
        except OSError:
            continue
        # An earlier local module shadows later search candidates.
        return _git_blob_sha1(data) == expected_sha
    return False


def _python_wrapper_ranges(
    text: str, rel_path: str, root: Path | None
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """UTF-8 byte spans of deferred operations, not eager call arguments.

    Conservative binding proof: only a unique module-level import is trusted.
    Any other binding of that name anywhere in the file makes it unresolved,
    including writes after the call (closures can execute after that write).
    This intentionally refuses some safe programs instead of guessing scopes.
    """
    data = text.encode("utf-8")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return [], [(0, len(data))]
    offsets = [0]
    for line in data.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))

    def span(node):
        return (
            offsets[node.lineno - 1] + node.col_offset,
            offsets[node.end_lineno - 1] + node.end_col_offset,
        )

    names = {"governed_action"}
    imports: dict[str, list[ast.ImportFrom]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "governed_action":
                    local = alias.asname or alias.name
                    names.add(local)
                    imports.setdefault(local, []).append(node)
    trusted = {
        name
        for name, nodes in imports.items()
        if len(nodes) == 1
        and nodes[0] in tree.body
        and nodes[0].module == "strix_wire"
        and nodes[0].level == 0
        and root is not None
        and _approved_local_module(root, rel_path, "strix_wire", _APPROVED_PY_WRAPPER_BLOB_SHA1)
    }
    for node in ast.walk(tree):
        bound: set[str] = set()
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.Import):
            bound.update(a.asname or a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if any(a.name == "*" for a in node.names):
                trusted.clear()
            bound.update(
                a.asname or a.name
                for a in node.names
                if a.name != "governed_action"
                or node not in tree.body
                or node.module != "strix_wire"
                or node.level != 0
            )
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            bound.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            bound.add(node.rest)
        trusted.difference_update(bound)
        # These constructs can replace a global binding without an AST Store.
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"exec", "eval", "globals", "locals"}
        ):
            trusted.clear()

    governed: list[tuple[int, int]] = []
    unresolved: list[tuple[int, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        if name not in names:
            continue
        if (
            name not in trusted
            or not isinstance(node.func, ast.Name)
            or node.lineno < imports[name][0].lineno
        ):
            unresolved.append(span(node))
            continue
        operations = [k.value for k in node.keywords if k.arg == "operation"]
        if len(node.args) >= 3:
            operations.append(node.args[2])
        if (
            len(operations) != 1
            or any(isinstance(a, ast.Starred) for a in node.args)
            or any(k.arg is None for k in node.keywords)
        ):
            unresolved.append(span(node))
            continue
        op = operations[0]
        # Lambda defaults execute while constructing the argument, before the
        # wrapper runs. Only the lambda BODY is deferred past its boundary.
        if isinstance(op, ast.Lambda):
            governed.append(span(op.body))
        elif isinstance(op, ast.Call):
            pass  # a call supplied as operation executes eagerly: OPEN
        else:
            unresolved.append(span(node))  # named callbacks need call-graph proof
    return governed, unresolved


def _js_wrapper_ranges(
    text: str, rel_path: str, root: Path | None
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Parse JS/TS/JSX/TSX; parser errors or absence are fail-closed.

    Like Python, a second binding/reference beyond direct calls invalidates
    the unique imported identity conservatively. No customer code is executed.
    """
    data = text.encode("utf-8")
    try:
        import tree_sitter_javascript
        import tree_sitter_typescript
        from tree_sitter import Language, Parser
    except ImportError:
        return [], [(0, len(data))]
    ext = Path(rel_path).suffix.lower()
    language = (
        tree_sitter_typescript.language_tsx()
        if ext == ".tsx"
        else tree_sitter_typescript.language_typescript()
        if ext == ".ts"
        else tree_sitter_javascript.language()
    )
    tree = Parser(Language(language)).parse(data)
    if tree.root_node.has_error:
        return [], [(0, len(data))]

    def walk(node):  # not recursive: generated code nests deeper than Python allows
        stack = [node]
        while stack:
            current = stack.pop()
            yield current
            stack.extend(reversed(current.named_children))

    nodes = list(walk(tree.root_node))
    names = {"governedAction"}
    imported: dict[str, list] = {}
    import_identifiers: set[int] = set()
    for node in nodes:
        if node.type != "import_statement":
            continue
        source = node.child_by_field_name("source")
        if source is None:
            continue
        specifier = data[source.start_byte + 1 : source.end_byte - 1].decode("utf-8")
        for entry in walk(node):
            if entry.type != "import_specifier":
                continue
            original = entry.child_by_field_name("name")
            alias = entry.child_by_field_name("alias")
            if original is None or original.text != b"governedAction":
                continue
            local_node = alias or original
            local = local_node.text.decode("utf-8")
            names.add(local)
            import_identifiers.update(n.start_byte for n in walk(entry) if n.type == "identifier")
            imported.setdefault(local, []).append((node, specifier))
    trusted = {
        name
        for name, entries in imported.items()
        if len(entries) == 1
        and entries[0][0].parent.type == "program"
        and b"import type" not in entries[0][0].text
        and all(not n.text.startswith(b"type ") for n in walk(entries[0][0]) if n.type == "import_specifier")
        and root is not None
        and _approved_local_module(root, rel_path, entries[0][1], _APPROVED_TS_WRAPPER_BLOB_SHA1)
    }
    for node in nodes:
        if node.type not in {"identifier", "shorthand_property_identifier_pattern"}:
            continue
        name = node.text.decode("utf-8")
        if name not in trusted or node.start_byte in import_identifiers:
            continue
        parent = node.parent
        if parent.type == "call_expression" and parent.child_by_field_name("function") == node:
            continue
        trusted.discard(name)

    governed: list[tuple[int, int]] = []
    unresolved: list[tuple[int, int]] = []
    for node in nodes:
        if node.type != "call_expression":
            continue
        function = node.child_by_field_name("function")
        if function is None:
            continue
        name = function.text.decode("utf-8")
        if function.type == "member_expression":
            prop = function.child_by_field_name("property")
            name = prop.text.decode("utf-8") if prop else ""
        if name not in names:
            continue
        args = node.child_by_field_name("arguments")
        arguments = [n for n in args.named_children if n.type != "comment"] if args else []
        if name not in trusted or function.type != "identifier" or len(arguments) != 2:
            unresolved.append((node.start_byte, node.end_byte))
            continue
        op = arguments[1]
        if op.type in {"arrow_function", "function_expression"}:
            body = op.child_by_field_name("body")
            if body:
                governed.append((body.start_byte, body.end_byte))
        elif op.type != "call_expression":
            unresolved.append((node.start_byte, node.end_byte))
        # Eager calls passed as operation are OPEN, never covered by the call.
    return governed, unresolved


def _runtime_is_reviewed(root: Path, rel_path: str, approved: dict[str, str]) -> bool:
    """True if a folder above ``rel_path`` holds the reviewed runtime, byte for byte."""
    top = root.resolve()
    for folder in (top / rel_path).parents:
        try:
            if all(_git_blob_sha1((folder / name).read_bytes()) == sha for name, sha in approved.items()):
                return True
        except OSError:
            pass
        if folder == top:
            break
    return False


def _call_end(text: str, opened: int) -> int:
    """Index just past the ``)`` matching the ``(`` at ``opened``; the end of the text if unclosed."""
    depth, i = 0, opened
    while i < len(text):
        ch = text[i]
        if ch in "\"'`":
            close = i + 1
            while close < len(text) and text[close] != ch:
                close += 2 if text[close] == "\\" and ch != "`" else 1
            i = close
        elif text.startswith("//", i):
            newline = text.find("\n", i)
            i = len(text) if newline < 0 else newline
        elif text.startswith("/*", i):
            close = text.find("*/", i + 2)
            i = len(text) if close < 0 else close + 1
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _runtime_wrapper_ranges(
    text: str, rel_path: str, root: Path | None, call: re.Pattern[str], approved: dict[str, str]
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Calls made through the copied Go or Java runtime.

    Governed only when that runtime is the reviewed one; a changed copy, or a
    package that merely has the same name, is unresolved.
    """
    spans = [
        (len(text[: m.start()].encode()), len(text[: _call_end(text, m.end() - 1)].encode()))
        for m in call.finditer(text)
    ]
    if spans and root is not None and _runtime_is_reviewed(root, rel_path, approved):
        return spans, []
    return [], spans


def _wrapper_line_ranges(
    text: str, rel_path: str, root: Path | None, *, ext: str | None = None
) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Historical name; ranges now address UTF-8 bytes with an exclusive end."""
    ext = ext or os.path.splitext(rel_path)[1].lower()
    if ext == ".py":
        return _python_wrapper_ranges(text, rel_path, root)
    if ext in _JS_TS_EXTS:
        return _js_wrapper_ranges(text, rel_path, root)
    if ext == ".go":
        return _runtime_wrapper_ranges(text, rel_path, root, _GO_WRAP_RE, _APPROVED_GO_RUNTIME)
    if ext == ".java":
        return _runtime_wrapper_ranges(text, rel_path, root, _JAVA_WRAP_RE, _APPROVED_JAVA_RUNTIME)
    if _GOVERNED_CALL_RE.search(text):
        return [], [(0, len(text.encode("utf-8")))]
    return [], []


# Inline opt-out directive. Matches `# strix: allow capability=<id> reason="..."`
# (or `// strix: allow ...` for JS/TS). Reason is required.
_OPT_OUT_RE = re.compile(
    r"""(?:\#|//)\s*strix:\s*allow\s+
        capability\s*=\s*([^\s"']+)\s+
        reason\s*=\s*"([^"]+)"
    """,
    re.VERBOSE,
)


# ---------------------------------------------------------------------------
# Policy: capability_id glob → SARIF severity
# ---------------------------------------------------------------------------

# Built-in policy used when the operator hasn't set one in ``.solo.toml``.
# Maps capability_id globs to SARIF severity. Most-specific glob (fewest
# wildcards) wins; ties broken by length, then alphabetical. The fallback
# is ``note`` so unknown capabilities are surfaced but never block CI.
DEFAULT_POLICY: dict[str, str] = {
    # Hard blockers — irreversible, externally observable.
    "payment.*": "error",
    "database.delete": "error",
    "database.migrate": "error",
    "infra.destroy": "error",
    "iam.grant": "error",
    "data.export": "error",
    # Warnings — high impact, sometimes legitimate, sometimes accidental.
    "ai.tool_use": "warning",
    "ai.agent_run": "warning",
    "email.send": "warning",
    "sms.send": "warning",
    "storage.delete": "warning",
    "database.update": "warning",
    "infra.apply": "warning",
    "iam.revoke": "warning",
    "flag.flip": "warning",
    "message.publish": "warning",
    # Notes — observability matter, not blockers.
    "ai.completion": "note",
    "ai.embedding": "note",
    "ai.retrieval": "note",
    "filesystem.delete": "note",
    "storage.write": "note",
    "database.create": "note",
    "*": "note",  # catchall
}


# What each severity MEANS, sourced from the ``DEFAULT_POLICY`` groupings in
# ``action_scanner.py``. Severity is assigned by policy, not intrinsic to the
# call site — an operator can rewrite it per capability in ``.solo.toml``.
#
# Load-bearing: severity is NOT a confidence score. It answers "if this runs
# with no governance, how bad is that?" — never "how sure is the scanner that
# it found something real." Conflating the two is the single most likely
# misreading of this report, so ``legend()`` states the distinction outright.
# Blast radius, read from the whole call and keyed by category. Presence of a marker means
# this occurrence is SCOPED (bounded subset); absence means unscoped — the
# whole-collection form. A category absent from this map is NOT ASSESSED,
# which is never the same as scoped.
#
# MIRRORS ``pattern_catalog.scope_markers_by_category()``. Duplicated rather
# than imported because this module is vendored standalone into the
# strix-personal plugin and the catalog is not;
# ``tests/test_action_scanner_scope.py`` fails the build if the two drift.
SCOPE_MARKERS_BY_CATEGORY: dict[str, tuple[str, ...]] = {
    "db-delete": (
        r"(?i)\bWHERE\b",
        r"\.(?:and|or)?[wW]here[A-Z]\w*\s*\(",
        r"\.(?:deleteMany|delete_many)\s*\(\s*\{\s*[^\s}]",
        r"\.(?:deleteOne|delete_one|findByIdAnd\w+|findOneAnd\w+|find_one_and_delete|delete_item)\s*\(",
        r"\.(?:delete|remove)\s*\(\s*[\w$.]",
        r"\.(?:filter|filter_by|exclude|get)\s*\(",
        r"\.delete\s*\([^()]*\)[^;]*?\.(?:eq|neq|gte?|lte?|in|is|i?like\w*|match|not|or|filter|contain\w*|overlaps|range\w+|textSearch)\s*\(",
        r"\bDelete(?:Item)?Command\b",
        r"\bsession\.delete\s*\(",
        r"\bwhere\b",
        r"\bwhere\s*:",
    ),
    "db-update": (r"\bwhere\s*:",),
}

_SCOPE_RE = {cat: [re.compile(m) for m in markers] for cat, markers in SCOPE_MARKERS_BY_CATEGORY.items()}


def assess_scope(category: str, line: str) -> str | None:
    """ "unscoped" | "scoped" | None (category not assessed)."""
    markers = _SCOPE_RE.get(category)
    if not markers:
        return None
    return "scoped" if any(m.search(line) for m in markers) else "unscoped"


SEVERITY_MEANING: dict[str, str] = {
    "error": "irreversible and externally observable — once it runs you cannot take it back, and the effect is visible outside your process",
    "warning": "high impact but sometimes legitimate — wants a human in the loop, not an automatic block",
    "note": "on the ledger for provenance, not because it is dangerous",
}

# The SECOND axis, and the one the default text report used to hide entirely:
# how sure the pattern match is that this really is that kind of call. This is
# false-positive risk and is unrelated to severity — a `medium` match can be
# `error` severity and vice versa.
CONFIDENCE_MEANING: dict[str, str] = {
    "high": "an unambiguous match (e.g. a literal DELETE FROM, a real SDK call)",
    "medium": "inferred from a weaker signal (e.g. a bare import) — check before acting",
}

# ---------------------------------------------------------------------------
# Remediation hints — the ONE place remediation text lives. Every output
# format (text, json, sarif, markdown) reads it through ``remediation_for``;
# nothing else may carry its own copy.
#
# A hint is advice, not a verdict: it never changes severity, confidence,
# first-proof eligibility, or the capability id, and routing a call through
# the proxy is not by itself evidence the call is governed (a row only
# leaves "open" once it is wrapped or suppressed).
# ---------------------------------------------------------------------------

_AI_EGRESS_DOC = "docs: https://www.strixgov.com (governed egress, self-hosted proxy)"
_AI_EGRESS_HINT = (
    "route this AI call through the self-hosted Strix governed egress proxy by pointing "
    "the SDK base URL at it (OpenAI: base_url= / OPENAI_BASE_URL; Anthropic: base_url= / "
    "ANTHROPIC_BASE_URL). A hint only — it does not change severity or wrap status. " + _AI_EGRESS_DOC
)

REMEDIATION_BY_CAPABILITY: dict[str, str] = {
    "ai.completion": _AI_EGRESS_HINT,
    "ai.embedding": _AI_EGRESS_HINT,
    "ai.retrieval": _AI_EGRESS_HINT,
    "ai.tool_use": _AI_EGRESS_HINT,
    "ai.agent_run": _AI_EGRESS_HINT,
}


def remediation_for(capability_id: str) -> str | None:
    """Return the remediation hint for ``capability_id``, or None."""
    return REMEDIATION_BY_CAPABILITY.get(capability_id)


def candidate_to_dict(c: Candidate) -> dict:
    """``asdict(c)`` plus a ``remediation`` field (None when no hint applies)."""
    d = asdict(c)
    d["remediation"] = remediation_for(c.capability_id)
    return d


@dataclass
class Policy:
    """Capability-glob → SARIF severity mapping with deterministic resolution.

    Resolution: for a given capability_id, all globs that match are
    collected, then sorted by specificity. Most-specific wins. Specificity
    is ``(fewer "*" chars, longer pattern, alphabetical)`` — the rule a
    human would naturally write also wins.

    ``Policy(rules={})`` is allowed and yields ``"note"`` for everything
    (acts as a "report but don't block" policy).
    """

    rules: dict[str, str] = field(default_factory=dict)

    @classmethod
    def default(cls) -> Policy:
        return cls(rules=dict(DEFAULT_POLICY))

    @classmethod
    def from_dict(cls, mapping: dict[str, str], *, merge_defaults: bool = True) -> Policy:
        """Build a Policy from a config-loaded dict. Merges over defaults
        unless ``merge_defaults=False`` (explicit operator override)."""
        if merge_defaults:
            merged = dict(DEFAULT_POLICY)
            merged.update(mapping)
            return cls(rules=merged)
        return cls(rules=dict(mapping))

    def severity_for(self, capability_id: str) -> str:
        """Return ``"error" | "warning" | "note"`` for a capability_id."""
        matches = [g for g in self.rules if fnmatch.fnmatchcase(capability_id, g)]
        if not matches:
            return "note"
        matches.sort(key=lambda g: (g.count("*"), -len(g), g))
        return self.rules[matches[0]]


def _apply_policy(candidates: list[Candidate], policy: Policy) -> None:
    """Mutate each candidate's ``severity`` to match the active policy."""
    for c in candidates:
        c.severity = policy.severity_for(c.capability_id)


def _is_test_path(path: str) -> bool:
    """True if the path looks like test code."""
    normalized = "/" + path.replace("\\", "/").lstrip("/") + "/"
    if any(marker in normalized for marker in TEST_PATH_MARKERS):
        return True
    name = os.path.basename(path)
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    stem, _, _ext = name.rpartition(".")
    return stem.endswith((".test", ".spec"))


def _iter_source_files(root: Path) -> list[Path]:
    """Yield candidate source files under root, skipping vendored junk."""
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in _SOURCE_EXTS:
                continue
            full = Path(dirpath) / fn
            out.append(full)
    return out


def _compile(patterns: list[tuple[str, str, str, str, str, frozenset[str]]]):
    return [(re.compile(pat), kind, cat, cap, conf, exts) for pat, kind, cat, cap, conf, exts in patterns]


def _governed_line_ranges(text: str) -> list[tuple[int, int]]:
    """Legacy helper retained for callers; name-only matches are UNTRUSTED.

    New scan paths use _wrapper_line_ranges(), which resolves wrapper identity.
    """
    return []


def _is_governed(line: int, ranges: list[tuple[int, int]]) -> bool:
    """True if the UTF-8 byte offset falls inside a deferred body span."""
    return any(start <= line < end for start, end in ranges)


# A line is "skippable" when looking backward from a candidate for an
# opt-out directive: blanks, comments, decorators, and the def/class
# signature line don't break the coverage. This is what makes the
# natural pattern work:
#
#     EXAMPLE (note: no actual directive — text is paraphrased)
#         strix-allow capability=payment.charge reason=<your-plan>
#         def legacy_charge():
#             return stripe.Charge.create(...)
#
# The directive sits two structural lines (decorator-style position +
# the `def` line) above the call, but a developer expects it to cover
# the function body.
_STRUCTURAL_LINE_PREFIXES = (
    "def ",
    "async def ",
    "class ",
    "function ",
    "export ",
    "@",
)


def _line_is_skippable(line: str) -> bool:
    """True if ``line`` is structural and doesn't break opt-out coverage."""
    stripped = line.strip()
    if not stripped:
        return True
    if stripped.startswith(("#", "//")):
        return True
    if stripped.startswith(_STRUCTURAL_LINE_PREFIXES):
        return True
    # Closing brackets / continuation lines.
    return stripped in ("):", "}", "{", "{}", "()")


def _parse_opt_outs(text: str) -> dict[int, tuple[str, str]]:
    """Return ``{line_no: (capability_glob, reason)}`` for opt-out directives.

    Coverage is resolved separately by ``_matching_opt_out`` so a single
    directive can cover the first executable line in a function body,
    not just the line immediately following.
    """
    out: dict[int, tuple[str, str]] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        m = _OPT_OUT_RE.search(line)
        if m:
            out[lineno] = (m.group(1), m.group(2))
    return out


def _matching_opt_out(
    line: int,
    capability_id: str,
    opt_outs: dict[int, tuple[str, str]],
    text_lines: list[str],
    *,
    lookback: int = 12,
) -> str | None:
    """Return the suppression reason if an opt-out covers this candidate.

    Coverage rules:
    1. Directive on the *same line* as the candidate (end-of-line comment).
    2. Directive on a previous line, with every line between the directive
       and the candidate being "skippable" (blank, comment, decorator,
       def/class signature, closing brace).

    The closest matching directive wins. The first non-skippable, non-
    directive line breaks the coverage chain.
    """
    if line in opt_outs:
        glob_, reason = opt_outs[line]
        if fnmatch.fnmatchcase(capability_id, glob_):
            return reason

    for offset in range(1, lookback + 1):
        prev = line - offset
        if prev < 1:
            break
        if prev in opt_outs:
            glob_, reason = opt_outs[prev]
            if fnmatch.fnmatchcase(capability_id, glob_):
                return reason
            # Closest directive doesn't match this capability — stop.
            break
        prev_idx = prev - 1
        if prev_idx >= len(text_lines):
            break
        if not _line_is_skippable(text_lines[prev_idx]):
            break
    return None


def _path_is_excluded(rel_path: str, patterns: list[str]) -> bool:
    """True if ``rel_path`` matches any glob in ``patterns``.

    Patterns are fnmatch-style. Patterns ending with ``/`` are treated as
    directory-prefix excludes (``tests/`` excludes everything under
    tests/). Patterns containing ``*`` use fnmatch directly.
    """
    normalized = rel_path.replace("\\", "/")
    for pattern in patterns:
        p = pattern.replace("\\", "/")
        if p.endswith("/") and (normalized.startswith(p) or f"/{p}" in f"/{normalized}"):
            return True
        if fnmatch.fnmatchcase(normalized, p):
            return True
        # Also try matching against any suffix path component (so
        # ``tests/*`` matches ``src/tests/foo.py``).
        if "/" in p and fnmatch.fnmatchcase(normalized, f"*/{p}"):
            return True
    return False


_NEARBY = 12  # a split call is at most this many lines, so any hit on its first line is this close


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


def _scan_text(
    text: str,
    rel_path: str,
    compiled,
    *,
    ext: str | None = None,
    root: Path | None = None,
    import_root: Path | None = None,
    import_cache: dict | None = None,
) -> list[Candidate]:
    """Run compiled patterns over an in-memory text blob.

    Used by ``scan()`` and ``scan_diff()`` so they share one matcher
    instead of duplicating the inner loop. ``import_root`` lets client names be
    followed into other files of the repository; it never affects wrapper trust.
    """
    if ext is None:
        ext = os.path.splitext(rel_path)[1].lower()
    out: list[Candidate] = []
    # The copied runtime names the calls it wraps, in comments and signatures.
    reviewed = _APPROVED_GO_RUNTIME if ext == ".go" else _APPROVED_JAVA_RUNTIME if ext == ".java" else {}
    if any(
        rel_path.replace(os.sep, "/").endswith(name) and _git_blob_sha1(text.encode()) == sha
        for name, sha in reviewed.items()
    ):
        return out
    text_lines = text.splitlines()
    byte_offset = 0
    rewrite = (
        client_names(text, import_root / rel_path if import_root else None, import_root, import_cache)
        if ext in _JS_TS_EXTS
        else lambda _line: []
    )
    # The same line with each SDK client under the name the patterns use.
    line_forms = [[(line, _same), *rewrite(line)] for line in text_lines]
    splits = [split_call(text_lines, i, ext) for i in range(len(text_lines))]
    split_forms = [[(s.text, _same), *rewrite(s.text)] if s else [] for s in splits]
    # Most files use few of the patterns, so drop the rest before going line by line.
    everything = "\n".join(form for forms in [*line_forms, *split_forms] for form, _ in forms)
    compiled = [entry for entry in compiled if ext in entry[5] and can_match(entry[0], everything)]
    if not compiled:
        return out
    governed_ranges, unresolved_ranges = _wrapper_line_ranges(text, rel_path, root, ext=ext)
    opt_outs = _parse_opt_outs(text)
    line_offsets: list[int] = []
    for lineno, raw_line in enumerate(text.splitlines(keepends=True), start=1):
        line_offsets.append(byte_offset)
        line = text_lines[lineno - 1]
        forms = line_forms[lineno - 1]
        # Output remains one finding per line. A line containing both an eager
        # and a deferred mutation must not acquire coverage from the latter.
        positions = [
            byte_offset + len(line[: original(m.start())].encode("utf-8"))
            for regex, *_ in compiled
            for form, original in forms
            for m in regex.finditer(form)
        ]
        line_governed = bool(positions) and all(_is_governed(pos, governed_ranges) for pos in positions)
        line_unresolved = bool(positions) and all(
            _is_governed(pos, governed_ranges) or _is_governed(pos, unresolved_ranges) for pos in positions
        )
        for regex, kind, category, capability_id, confidence, _ in compiled if positions else ():
            start = next((original(m.start()) for form, original in forms if (m := regex.search(form))), None)
            if start is not None:
                reason = _matching_opt_out(lineno, capability_id, opt_outs, text_lines)
                out.append(
                    Candidate(
                        file=rel_path,
                        line=lineno,
                        snippet=line.rstrip(),
                        kind=kind,
                        category=category,
                        capability_id=capability_id,
                        confidence=confidence,
                        governed=line_governed,
                        governance_status=(
                            "GOVERNED" if line_governed else "UNRESOLVED" if line_unresolved else "OPEN"
                        ),
                        suppressed=reason is not None,
                        suppressed_reason=reason,
                        # Only assessed here: the two dependency-manifest
                        # construction sites below carry a package name in
                        # `snippet`, not a source line, so there is nothing
                        # to test for scope.
                        scope=assess_scope(category, statement(text_lines, lineno - 1, start, ext)),
                    )
                )
                break  # one hit per line is enough
        split = splits[lineno - 1]
        if split:
            found = _split_match(split, split_forms[lineno - 1], compiled)
            if found:
                (index, column), (_, kind, category, capability_id, confidence, _) = found
                begins = split.begins(index) + 1
                if not any(c.line == begins and c.capability_id == capability_id for c in out[-_NEARBY:]):
                    position = line_offsets[index] + len(text_lines[index][:column].encode("utf-8"))
                    governed = _is_governed(position, governed_ranges)
                    unresolved = _is_governed(position, unresolved_ranges)
                    reason = _matching_opt_out(begins, capability_id, opt_outs, text_lines)
                    out.append(
                        Candidate(
                            file=rel_path,
                            line=begins,
                            snippet=split.text,
                            kind=kind,
                            category=category,
                            capability_id=capability_id,
                            confidence=confidence,
                            governed=governed,
                            governance_status="GOVERNED"
                            if governed
                            else "UNRESOLVED"
                            if unresolved
                            else "OPEN",
                            suppressed=reason is not None,
                            suppressed_reason=reason,
                            scope=assess_scope(category, statement(text_lines, index, column, ext)),
                        )
                    )
        byte_offset += len(raw_line.encode("utf-8"))
    return out


def _rank_and_limit(candidates: list[Candidate], limit: int) -> list[Candidate]:
    confidence_rank = {"high": 0, "medium": 1}
    kind_rank = {"mutation": 0, "ai": 1}
    candidates.sort(
        key=lambda c: (
            confidence_rank.get(c.confidence, 9),
            kind_rank.get(c.kind, 9),
            c.file,
            c.line,
        )
    )
    return candidates[:limit]


def scan(
    root: Path,
    limit: int = 50,
    *,
    include_mutations: bool = True,
    include_ai: bool = False,
    include_deps: bool = False,
    include_governed: bool = True,
    exclude_paths: list[str] | None = None,
    policy: Policy | None = None,
    include_document_stores: bool = False,
) -> list[Candidate]:
    """Scan ``root`` and return candidates ranked by confidence then path.

    By default returns only mutation candidates (back-compat with the
    /strix-wire skill behavior). Set ``include_ai=True`` to add AI
    surfaces; set ``include_mutations=False`` for AI-only output.

    Set ``include_deps=True`` to also scan dependency manifests
    (``pyproject.toml``, ``requirements*.txt``, ``package.json``) for
    known AI SDK packages — useful for catching transitive AI usage
    where the imports don't appear in your own source.

    By default candidates whose call site appears already wrapped with
    ``governed_action()`` are still returned but marked
    ``governed=True``. Set ``include_governed=False`` to exclude them.

    ``exclude_paths`` is a list of fnmatch-style globs; matching files
    are skipped. ``policy`` controls capability → severity mapping;
    defaults to ``Policy.default()``.
    """
    if not (include_mutations or include_ai or include_deps or include_document_stores):
        return []

    excludes = exclude_paths or []
    active_policy = policy or Policy.default()
    if include_document_stores:
        # The overlay adds only the database.write.* severities; it leaves every
        # other capability's severity as the caller's policy set it.
        active_policy = Policy(rules={**active_policy.rules, **DOCUMENT_STORE_POLICY_OVERLAY})

    patterns: list[tuple[str, str, str, str, str, frozenset[str]]] = []
    if include_mutations:
        patterns.extend(MUTATION_PATTERNS)
    if include_ai:
        patterns.extend(AI_PATTERNS)
    compiled = _compile(patterns)

    candidates: list[Candidate] = []
    import_cache: dict = {}
    if patterns:
        for src in _iter_source_files(root):
            rel = str(src.relative_to(root))
            if _is_test_path(rel):
                continue
            if excludes and _path_is_excluded(rel, excludes):
                continue
            try:
                text = src.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            candidates.extend(
                _scan_text(
                    text,
                    rel,
                    compiled,
                    ext=src.suffix.lower(),
                    root=root,
                    import_root=root,
                    import_cache=import_cache,
                )
            )

    if include_deps:
        for c in scan_dependencies(root):
            if not (excludes and _path_is_excluded(c.file, excludes)):
                candidates.append(c)

    if include_document_stores:
        for c in scan_document_stores(root, policy=active_policy)["candidates"]:
            if not (excludes and _path_is_excluded(c.file, excludes)):
                candidates.append(c)

    if not include_governed:
        candidates = [c for c in candidates if not c.governed]

    _apply_policy(candidates, active_policy)

    return _rank_and_limit(candidates, limit)


def find_unidentified_clients(root: Path, exclude_paths: list[str] | None = None) -> list[dict]:
    """JS/TS calls that look consequential but whose SDK client is unknown.

    These are NOT candidates and are in no count or ratio: the scanner cannot say
    what they do. They are listed so that a gap is visible instead of silent.
    """
    compiled = _compile(MUTATION_PATTERNS)
    import_cache: dict = {}
    out: list[dict] = []
    for src in _iter_source_files(root):
        rel = str(src.relative_to(root))
        if src.suffix.lower() not in _JS_TS_EXTS or _is_test_path(rel):
            continue
        if exclude_paths and _path_is_excluded(rel, exclude_paths):
            continue
        try:
            text = src.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if not unidentified_calls(text, set()):
            continue
        found = _scan_text(
            text, rel, compiled, ext=src.suffix.lower(), import_root=root, import_cache=import_cache
        )
        for line, capability, code in unidentified_calls(text, {c.line for c in found}):
            out.append({"file": rel, "line": line, "likely_capability": capability, "snippet": code})
    return sorted(out, key=lambda c: (c["file"], c["line"]))


def summarize(candidates: list[Candidate]) -> ScanSummary:
    """Roll up a flat candidate list into kind/category/capability counts."""
    summary = ScanSummary(candidates=candidates)
    for c in candidates:
        summary.by_kind[c.kind] = summary.by_kind.get(c.kind, 0) + 1
        summary.by_category[c.category] = summary.by_category.get(c.category, 0) + 1
        summary.by_capability[c.capability_id] = summary.by_capability.get(c.capability_id, 0) + 1
        summary.by_severity[c.severity] = summary.by_severity.get(c.severity, 0) + 1
        if c.governed:
            summary.governed_count += 1
        else:
            summary.ungoverned_count += 1
        if c.governance_status == "UNRESOLVED":
            summary.unresolved_count += 1
        if c.suppressed:
            summary.suppressed_count += 1
        # Blocking = ungoverned + unsuppressed + error-severity. This is
        # what ``--fail-on-open`` keys off of.
        if not c.governed and not c.suppressed and c.severity == "error":
            summary.blocking_count += 1
    return summary


def coverage_ratio(summary: ScanSummary) -> float:
    """Return governance coverage: (governed + suppressed) / total.

    Suppressed candidates count as "accepted" because the operator has
    explicitly justified them; they should not penalize the coverage
    metric. Returns 1.0 when no candidates exist (vacuous truth).
    """
    total = summary.governed_count + summary.ungoverned_count
    if total == 0:
        return 1.0
    suppressed_open = sum(1 for c in summary.candidates if c.suppressed and not c.governed)
    accepted = summary.governed_count + suppressed_open
    return min(1.0, accepted / total)


# ---------------------------------------------------------------------------
# Dependency-manifest scanning
# ---------------------------------------------------------------------------

# Known-AI dependency map. Keys are normalized to lowercase with hyphens
# (the PyPI convention) for matching against pyproject / requirements.
# capability_id is the best-guess governance bucket for the package.
PY_AI_DEPS: dict[str, tuple[str, str]] = {
    # Provider SDKs.
    "anthropic": ("ai-dependency", "ai.completion"),
    "openai": ("ai-dependency", "ai.completion"),
    "cohere": ("ai-dependency", "ai.completion"),
    "mistralai": ("ai-dependency", "ai.completion"),
    "groq": ("ai-dependency", "ai.completion"),
    "ollama": ("ai-dependency", "ai.completion"),
    "replicate": ("ai-dependency", "ai.completion"),
    "google-generativeai": ("ai-dependency", "ai.completion"),
    "google-genai": ("ai-dependency", "ai.completion"),
    "vertexai": ("ai-dependency", "ai.completion"),
    "litellm": ("ai-dependency", "ai.completion"),
    "huggingface-hub": ("ai-dependency", "ai.completion"),
    "transformers": ("ai-dependency", "ai.completion"),
    # LangChain family.
    "langchain": ("ai-dependency", "ai.completion"),
    "langchain-core": ("ai-dependency", "ai.completion"),
    "langchain-community": ("ai-dependency", "ai.completion"),
    "langchain-anthropic": ("ai-dependency", "ai.completion"),
    "langchain-openai": ("ai-dependency", "ai.completion"),
    "langchain-google-genai": ("ai-dependency", "ai.completion"),
    # Agent frameworks.
    "langgraph": ("ai-dependency", "ai.agent_run"),
    "llama-index": ("ai-dependency", "ai.agent_run"),
    "llamaindex": ("ai-dependency", "ai.agent_run"),
    "crewai": ("ai-dependency", "ai.agent_run"),
    "autogen": ("ai-dependency", "ai.agent_run"),
    "pyautogen": ("ai-dependency", "ai.agent_run"),
    "autogen-agentchat": ("ai-dependency", "ai.agent_run"),
    "smolagents": ("ai-dependency", "ai.agent_run"),
    "claude-agent-sdk": ("ai-dependency", "ai.agent_run"),
    "instructor": ("ai-dependency", "ai.completion"),
    "dspy-ai": ("ai-dependency", "ai.completion"),
    "guidance": ("ai-dependency", "ai.completion"),
    "outlines": ("ai-dependency", "ai.completion"),
    # MCP / tool-use.
    "mcp": ("ai-dependency", "ai.tool_use"),
    "fastmcp": ("ai-dependency", "ai.tool_use"),
    # Vector / retrieval.
    "pinecone-client": ("ai-dependency", "ai.retrieval"),
    "pinecone": ("ai-dependency", "ai.retrieval"),
    "chromadb": ("ai-dependency", "ai.retrieval"),
    "weaviate-client": ("ai-dependency", "ai.retrieval"),
    "qdrant-client": ("ai-dependency", "ai.retrieval"),
    "faiss-cpu": ("ai-dependency", "ai.retrieval"),
    "faiss-gpu": ("ai-dependency", "ai.retrieval"),
    "sentence-transformers": ("ai-dependency", "ai.embedding"),
}

JS_AI_DEPS: dict[str, tuple[str, str]] = {
    # Provider SDKs.
    "@anthropic-ai/sdk": ("ai-dependency", "ai.completion"),
    "@anthropic-ai/bedrock-sdk": ("ai-dependency", "ai.completion"),
    "@anthropic-ai/vertex-sdk": ("ai-dependency", "ai.completion"),
    "openai": ("ai-dependency", "ai.completion"),
    "ai": ("ai-dependency", "ai.completion"),
    "@ai-sdk/anthropic": ("ai-dependency", "ai.completion"),
    "@ai-sdk/openai": ("ai-dependency", "ai.completion"),
    "@ai-sdk/google": ("ai-dependency", "ai.completion"),
    "@ai-sdk/mistral": ("ai-dependency", "ai.completion"),
    "cohere-ai": ("ai-dependency", "ai.completion"),
    "@google/generative-ai": ("ai-dependency", "ai.completion"),
    "@google-cloud/vertexai": ("ai-dependency", "ai.completion"),
    "@mistralai/mistralai": ("ai-dependency", "ai.completion"),
    "mistralai": ("ai-dependency", "ai.completion"),
    "groq-sdk": ("ai-dependency", "ai.completion"),
    "ollama": ("ai-dependency", "ai.completion"),
    "replicate": ("ai-dependency", "ai.completion"),
    # LangChain family.
    "langchain": ("ai-dependency", "ai.completion"),
    "@langchain/core": ("ai-dependency", "ai.completion"),
    "@langchain/anthropic": ("ai-dependency", "ai.completion"),
    "@langchain/openai": ("ai-dependency", "ai.completion"),
    "@langchain/community": ("ai-dependency", "ai.completion"),
    # Agent frameworks.
    "@anthropic-ai/agent-sdk": ("ai-dependency", "ai.agent_run"),
    "@langchain/langgraph": ("ai-dependency", "ai.agent_run"),
    "langgraph": ("ai-dependency", "ai.agent_run"),
    "crewai": ("ai-dependency", "ai.agent_run"),
    "llamaindex": ("ai-dependency", "ai.agent_run"),
    # MCP.
    "@modelcontextprotocol/sdk": ("ai-dependency", "ai.tool_use"),
    # Vector / retrieval.
    "@pinecone-database/pinecone": ("ai-dependency", "ai.retrieval"),
    "chromadb": ("ai-dependency", "ai.retrieval"),
    "weaviate-ts-client": ("ai-dependency", "ai.retrieval"),
    "weaviate-client": ("ai-dependency", "ai.retrieval"),
    "@qdrant/js-client-rest": ("ai-dependency", "ai.retrieval"),
    "@qdrant/qdrant-js": ("ai-dependency", "ai.retrieval"),
}


def _normalize_pkg_name(name: str) -> str:
    return name.strip().lower().replace("_", "-")


_PEP508_NAME_RE = re.compile(r"^\s*([A-Za-z0-9_][A-Za-z0-9_\-.]*)")


def _spec_to_name(spec: str) -> str | None:
    """Parse a PEP 508 spec like ``anthropic>=0.40`` to ``anthropic``."""
    if not isinstance(spec, str):
        return None
    m = _PEP508_NAME_RE.match(spec)
    if not m:
        return None
    return _normalize_pkg_name(m.group(1))


def _find_name_line(text_lines: list[str], name: str, *, quoted: bool = False) -> int:
    """Return the 1-based line where ``name`` first appears as a token.

    Both ``_`` and ``-`` variants of the name match (PEP 503 normalization).
    """
    needle = _normalize_pkg_name(name)
    # Match name as a word, optionally inside quotes — case-insensitive,
    # _ and - are interchangeable.
    pattern = re.compile(
        r"['\"]?\b" + re.escape(needle).replace(r"\-", r"[-_]") + r"\b['\"]?",
        re.IGNORECASE,
    )
    for i, line in enumerate(text_lines, start=1):
        normalized = line.replace("_", "-")
        if pattern.search(normalized):
            return i
    return 1


def _parse_pyproject_deps(path: Path) -> list[tuple[str, int]]:
    """Return ``[(normalized_name, line_no), …]`` from a ``pyproject.toml``."""
    try:
        if sys.version_info >= (3, 11):
            import tomllib
        else:
            import tomli as tomllib
    except ImportError:  # pragma: no cover
        return []

    try:
        text = path.read_text(encoding="utf-8")
        data = tomllib.loads(text)
    except (OSError, Exception):
        return []

    names: set[str] = set()

    project = data.get("project", {}) if isinstance(data, dict) else {}
    if isinstance(project, dict):
        for spec in project.get("dependencies", []) or []:
            n = _spec_to_name(spec)
            if n:
                names.add(n)
        opt = project.get("optional-dependencies", {}) or {}
        if isinstance(opt, dict):
            for specs in opt.values():
                for spec in specs or []:
                    n = _spec_to_name(spec)
                    if n:
                        names.add(n)

    # Poetry-style.
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data, dict) else {}
    if isinstance(poetry, dict):
        for key in ("dependencies", "dev-dependencies"):
            block = poetry.get(key, {}) or {}
            if isinstance(block, dict):
                for n in block:
                    if n and n.lower() != "python":
                        names.add(_normalize_pkg_name(n))

    lines = text.splitlines()
    return [(n, _find_name_line(lines, n)) for n in sorted(names)]


def _parse_requirements_txt(path: Path) -> list[tuple[str, int]]:
    """Return ``[(normalized_name, line_no), …]`` from a ``requirements*.txt``."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    out: list[tuple[str, int]] = []
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        n = _spec_to_name(line)
        if n:
            out.append((n, i))
    return out


def _parse_package_json(path: Path) -> list[tuple[str, int]]:
    """Return ``[(name, line_no), …]`` from a ``package.json``."""
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text)
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(data, dict):
        return []
    names: set[str] = set()
    for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        block = data.get(key, {})
        if isinstance(block, dict):
            for name in block:
                if isinstance(name, str):
                    names.add(name)
    lines = text.splitlines()
    return [(n, _find_name_line(lines, n)) for n in sorted(names)]


def scan_dependencies(root: Path) -> list[Candidate]:
    """Scan dependency manifests under ``root`` for known AI SDK packages.

    Walks ``pyproject.toml``, ``requirements*.txt``, and ``package.json``
    files (the manifest is in the repo root or a direct subdirectory of
    the root — we don't recurse into vendored junk). Each known AI
    package becomes a ``Candidate`` with ``category="ai-dependency"``.

    Honors ``# strix: allow capability=<id> reason="..."`` directives
    in the manifest file itself — same syntax as source files. This
    matters for cases like a TOML ``mcp = ["mcp>=1.0"]`` line where the
    package name happens to overlap with a capability ID and an inline
    same-line directive is the cleanest way to suppress.
    """
    out: list[Candidate] = []

    def _emit(
        rel: str, name: str, line: int, dep_map: dict[str, tuple[str, str]], manifest_path: Path
    ) -> None:
        if name not in dep_map:
            return
        category, capability_id = dep_map[name]
        # Parse opt-out directives from the manifest text and honor
        # the same coverage semantics as source files.
        try:
            text = manifest_path.read_text(encoding="utf-8")
        except OSError:
            text = ""
        opt_outs = _parse_opt_outs(text)
        text_lines = text.splitlines()
        reason = _matching_opt_out(line, capability_id, opt_outs, text_lines)
        out.append(
            Candidate(
                file=rel,
                line=line,
                snippet=name,
                kind="ai",
                category=category,
                capability_id=capability_id,
                confidence="high",
                suppressed=reason is not None,
                suppressed_reason=reason,
            )
        )

    for manifest_name, parser, dep_map in (
        ("pyproject.toml", _parse_pyproject_deps, PY_AI_DEPS),
        ("package.json", _parse_package_json, JS_AI_DEPS),
    ):
        manifest = root / manifest_name
        if not manifest.is_file():
            continue
        for name, line in parser(manifest):
            _emit(manifest_name, name, line, dep_map, manifest)

    # requirements*.txt — multiple variants may exist.
    for req in sorted(root.glob("requirements*.txt")):
        for name, line in _parse_requirements_txt(req):
            _emit(req.name, name, line, PY_AI_DEPS, req)

    return out


# ---------------------------------------------------------------------------
# Diff-since-baseline (catch newly-introduced action points)
# ---------------------------------------------------------------------------


def _git_changed_files(root: Path, since_ref: str) -> list[str]:
    """Return paths changed (Added/Modified/Renamed) since ``since_ref``."""
    result = subprocess.run(
        [
            "git",
            "diff",
            "--name-only",
            # Relative to root, which may be a folder inside the repository.
            "--relative",
            # Unquoted, or a name with an accent in it matches no file.
            "-z",
            # A renamed or copied file is an added one.
            "--no-renames",
            "--diff-filter=AMT",
            f"{since_ref}...HEAD",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        stderr = result.stderr.strip()
        # Friendly hint for the common pre-commit failure mode: the user
        # is running the hook in a repo that hasn't fetched the base ref.
        if "ambiguous argument" in stderr or "unknown revision" in stderr:
            hint = (
                f"Couldn't resolve git ref {since_ref!r}. "
                f"Try `git fetch origin {since_ref.removeprefix('origin/')}` first, "
                f"or pass a ref that exists locally (e.g. `--since HEAD~1`). "
                f"Underlying error: {stderr}"
            )
            raise RuntimeError(hint)
        if "not a git repository" in stderr.lower():
            raise RuntimeError(f"--since needs a git repository, and {root} is not a git repository")
        raise RuntimeError(f"git diff failed: {stderr}")
    return [name for name in result.stdout.split("\0") if name]


def _git_show(root: Path, ref: str, path: str) -> str | None:
    """Return file contents at ``ref:path``, or None if the file didn't exist."""
    result = subprocess.run(
        ["git", "show", f"{ref}:./{path}"],  # relative to root
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout


UNREADABLE = "could not be read as text"


def scan_diff(
    root: Path,
    since_ref: str,
    *,
    include_mutations: bool = True,
    include_ai: bool = False,
    include_deps: bool = False,
    include_governed: bool = True,
    exclude_paths: list[str] | None = None,
    policy: Policy | None = None,
    limit: int = 100,
    honour_comments: bool = True,
) -> list[Candidate]:
    """Return candidates that exist in HEAD but not at ``since_ref``.

    Useful in PRs: ``solo govern scan --since main`` surfaces only
    action points introduced by the current branch.

    Implementation: list files changed since ``since_ref``, scan each
    in both versions, and return the set difference on
    ``(file, capability_id, snippet)``.

    With ``honour_comments=False`` a ``strix: allow`` comment does not suppress
    a new candidate: the comment is part of the change being judged. The reason
    it gives is kept in ``suppressed_reason``.
    """
    if not (include_mutations or include_ai or include_deps):
        return []

    changed = set(_git_changed_files(root, since_ref))
    if not changed:
        return []

    excludes = exclude_paths or []
    active_policy = policy or Policy.default()

    patterns: list[tuple[str, str, str, str, str, frozenset[str]]] = []
    if include_mutations:
        patterns.extend(MUTATION_PATTERNS)
    if include_ai:
        patterns.extend(AI_PATTERNS)
    compiled = _compile(patterns)

    # Head candidates from the working tree, restricted to changed files
    # (manifests included).
    head_candidates: list[Candidate] = []
    import_cache: dict = {}
    if patterns:
        for src in _iter_source_files(root):
            rel = src.relative_to(root).as_posix()  # as git writes it, also on Windows
            if _is_test_path(rel):
                continue
            if rel not in changed:
                continue
            if excludes and _path_is_excluded(rel, excludes):
                continue
            try:
                text = src.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            head_candidates.extend(
                _scan_text(
                    text, rel, compiled, ext=src.suffix.lower(), import_root=root, import_cache=import_cache
                )
            )

    if include_deps:
        for c in scan_dependencies(root):
            if c.file not in changed:
                continue
            if excludes and _path_is_excluded(c.file, excludes):
                continue
            head_candidates.append(c)

    # Build the REF baseline set: scan the REF version of each changed file.
    ref_signatures: set[tuple[str, str, str]] = set()
    for rel in changed:
        ref_text = _git_show(root, since_ref, rel)
        if ref_text is None:
            continue
        ext = os.path.splitext(rel)[1].lower()
        if rel.endswith(("pyproject.toml", "package.json")) or rel.endswith(".txt"):
            # Dep manifest in REF — scan its dep list.
            ref_deps = _ref_dep_candidates(rel, ref_text)
            for c in ref_deps:
                ref_signatures.add((c.file, c.capability_id, c.snippet))
            continue
        if ext not in _SOURCE_EXTS:
            continue
        for c in _scan_text(ref_text, rel, compiled, ext=ext, import_root=root, import_cache=import_cache):
            ref_signatures.add((c.file, c.capability_id, c.snippet.strip()))

    new_only = [
        c for c in head_candidates if (c.file, c.capability_id, c.snippet.strip()) not in ref_signatures
    ]

    if not honour_comments:
        for c in new_only:
            c.suppressed = False

    if not include_governed:
        new_only = [c for c in new_only if not c.governed]

    _apply_policy(new_only, active_policy)

    return _rank_and_limit(new_only, limit)


def unchecked_changes(root: Path, since_ref: str, exclude_paths: list[str] | None = None) -> list[dict]:
    """Changed source files that ``scan_diff`` did not check, each with the reason."""
    out = []
    for rel in sorted(_git_changed_files(root, since_ref)):
        if os.path.splitext(rel)[1].lower() not in _SOURCE_EXTS:
            continue
        reason = ""
        if any(part in SKIP_DIRS for part in rel.split("/")[:-1]):
            reason = "in a folder of generated or third-party code"
        elif _is_test_path(rel):
            reason = "test code"
        elif exclude_paths and _path_is_excluded(rel, exclude_paths):
            reason = "excluded by settings"
        else:
            try:
                (root / rel).read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError):
                reason = UNREADABLE
        if reason:
            out.append({"file": rel, "reason": reason})
    return out


def _ref_dep_candidates(rel: str, text: str) -> list[Candidate]:
    """Parse a manifest's text content (from ``git show``) and yield deps."""
    out: list[Candidate] = []

    def _emit(name: str, line: int, dep_map: dict[str, tuple[str, str]]) -> None:
        if name in dep_map:
            category, capability_id = dep_map[name]
            out.append(
                Candidate(
                    file=rel,
                    line=line,
                    snippet=name,
                    kind="ai",
                    category=category,
                    capability_id=capability_id,
                    confidence="high",
                )
            )

    if rel.endswith("pyproject.toml"):
        try:
            if sys.version_info >= (3, 11):
                import tomllib
            else:
                import tomli as tomllib
            data = tomllib.loads(text)
        except Exception:
            return []
        names: set[str] = set()
        project = data.get("project", {}) if isinstance(data, dict) else {}
        for spec in project.get("dependencies", []) or []:
            n = _spec_to_name(spec)
            if n:
                names.add(n)
        for specs in (project.get("optional-dependencies", {}) or {}).values():
            for spec in specs or []:
                n = _spec_to_name(spec)
                if n:
                    names.add(n)
        poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data, dict) else {}
        if isinstance(poetry, dict):
            for key in ("dependencies", "dev-dependencies"):
                block = poetry.get(key, {}) or {}
                if isinstance(block, dict):
                    for n in block:
                        if n and n.lower() != "python":
                            names.add(_normalize_pkg_name(n))
        lines = text.splitlines()
        for n in sorted(names):
            _emit(n, _find_name_line(lines, n), PY_AI_DEPS)
        return out

    if rel.endswith("package.json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return []
        if not isinstance(data, dict):
            return []
        names = set()
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            block = data.get(key, {})
            if isinstance(block, dict):
                for name in block:
                    if isinstance(name, str):
                        names.add(name)
        lines = text.splitlines()
        for n in sorted(names):
            _emit(n, _find_name_line(lines, n), JS_AI_DEPS)
        return out

    if rel.endswith(".txt") and "requirements" in os.path.basename(rel):
        for i, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            n = _spec_to_name(line)
            if n:
                _emit(n, i, PY_AI_DEPS)
        return out

    return out


# ---------------------------------------------------------------------------
# SARIF v2.1.0 emitter
# ---------------------------------------------------------------------------

# Project metadata embedded in the SARIF driver block. ``version`` is
# best-effort; if importing the package version fails we fall back to a
# sentinel so the SARIF still validates.
_TOOL_NAME = "solo-govern"
# Emitted into SARIF as run.tool.driver.informationUri and as the base of every
# rule's helpUri, so external consumers (GitHub code scanning, IDEs) follow it.
# The product homepage is public. The source repository is not (checked
# 2026-12-15), so a link to it was a dead end for anyone outside Strix.
_TOOL_INFORMATION_URI = "https://www.strixgov.com"
_SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)


def _tool_version() -> str:
    try:
        from solo_builder import __version__

        return str(__version__)
    except Exception:  # pragma: no cover — never crash SARIF on metadata
        return "0.0.0"


def _fingerprint(c: Candidate) -> str:
    """Stable fingerprint for SARIF dedup across re-runs."""
    payload = f"{c.file}|{c.capability_id}|{c.snippet.strip()}".encode()
    return hashlib.sha256(payload).hexdigest()[:16]


def _rule_descriptor(capability_id: str, severity: str, kind: str) -> dict:
    """Build a SARIF reporting-descriptor for a capability_id."""
    return {
        "id": capability_id,
        "name": capability_id.replace(".", "_").replace("-", "_"),
        "shortDescription": {
            "text": f"{capability_id} action point ({kind})",
        },
        "fullDescription": {
            "text": (
                f"Call site matching the Strix governance capability "
                f"'{capability_id}'. Wrap with governed_action(...) to "
                f"produce a verifiable evidence record on every "
                f"invocation."
            ),
        },
        "helpUri": f"{_TOOL_INFORMATION_URI}#capability-{capability_id}",
        "defaultConfiguration": {"level": severity},
    }


def to_sarif(candidates: list[Candidate], *, repo_uri: str | None = None) -> dict:
    """Render a SARIF v2.1.0 document for ``candidates``.

    Each candidate becomes one ``result`` whose ``ruleId`` is its
    ``capability_id``. Suppressed candidates carry a ``suppressions`` array
    per SARIF spec, which GitHub Code Scanning and most other consumers
    use to hide them from the default view.
    """
    # One rule descriptor per unique capability_id seen.
    by_cap: dict[str, Candidate] = {}
    for c in candidates:
        if c.capability_id not in by_cap:
            by_cap[c.capability_id] = c
    rules = [_rule_descriptor(c.capability_id, c.severity, c.kind) for c in by_cap.values()]

    results = []
    for c in candidates:
        result: dict = {
            "ruleId": c.capability_id,
            "level": c.severity,
            "message": {
                "text": (
                    f"Ungoverned {c.capability_id} action point"
                    if not c.governed
                    else f"{c.capability_id} action point (governed)"
                ),
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": c.file},
                        "region": {
                            "startLine": c.line,
                            "snippet": {"text": c.snippet.strip()},
                        },
                    }
                }
            ],
            "partialFingerprints": {"strixActionPoint/v1": _fingerprint(c)},
            "properties": {
                "capability_id": c.capability_id,
                "kind": c.kind,
                "category": c.category,
                "confidence": c.confidence,
                "governed": c.governed,
            },
        }
        hint = remediation_for(c.capability_id)
        if hint:
            result["properties"]["remediation"] = hint
            result["message"]["text"] += f". Remediation: {hint}"
        if c.suppressed:
            result["suppressions"] = [
                {
                    "kind": "inSource",
                    "justification": c.suppressed_reason or "(no reason given)",
                }
            ]
        results.append(result)

    run: dict = {
        "tool": {
            "driver": {
                "name": _TOOL_NAME,
                "version": _tool_version(),
                "informationUri": _TOOL_INFORMATION_URI,
                "rules": rules,
            }
        },
        "results": results,
    }
    if repo_uri:
        run["versionControlProvenance"] = [{"repositoryUri": repo_uri}]

    return {
        "$schema": _SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [run],
    }


# ---------------------------------------------------------------------------
# Markdown report (used by `solo govern scan --format markdown` and the
# GitHub Action's sticky PR comment).
# ---------------------------------------------------------------------------

_SEVERITY_BADGE = {
    "error": "🔴 error",
    "warning": "🟡 warning",
    "note": "🔵 note",
}


def _md_escape_pipe(text: str) -> str:
    """Escape `|` characters that would break a markdown table cell."""
    return text.replace("|", "\\|")


def _md_snippet(snippet: str, max_len: int = 80) -> str:
    """Render a code snippet for a markdown table cell."""
    s = snippet.strip()
    if len(s) > max_len:
        s = s[: max_len - 1] + "…"
    return f"`{_md_escape_pipe(s)}`"


def to_markdown(
    candidates: list[Candidate],
    *,
    title: str = "Strix Governance",
    since_ref: str | None = None,
    repo_name: str | None = None,
    sha: str | None = None,
    max_rows_per_table: int = 25,
) -> str:
    """Render a PR-comment-ready markdown report.

    Surfaces three tables: open (ungoverned, unsuppressed), governed,
    and suppressed. Each table caps at ``max_rows_per_table`` rows; the
    SARIF / JSON outputs carry the full list for tools that need it.
    """
    summary = summarize(candidates)
    coverage = coverage_ratio(summary)

    parts: list[str] = []
    repo_label = f" — `{repo_name}`" if repo_name else ""
    parts.append(f"## 🔒 {title}{repo_label}")
    parts.append("")

    if not candidates:
        scope = f" since `{since_ref}`" if since_ref else ""
        parts.append(f"✅ No action points found{scope}.")
        if sha:
            parts.append("")
            parts.append(f"<sub>Scanned at commit `{sha[:7]}`.</sub>")
        return "\n".join(parts) + "\n"

    headline_bits = [
        f"**Total:** {len(candidates)}",
        f"**Coverage:** {coverage:.1%}",
        f"**Blocking:** {summary.blocking_count}",
        f"**Governed:** {summary.governed_count}",
        f"**Suppressed:** {summary.suppressed_count}",
    ]
    if since_ref:
        headline_bits.append(f"_diff since `{since_ref}`_")
    parts.append(" · ".join(headline_bits))
    parts.append("")

    open_rows = [c for c in candidates if not c.governed and not c.suppressed]
    governed_rows = [c for c in candidates if c.governed]
    suppressed_rows = [c for c in candidates if c.suppressed]

    if open_rows:
        # Sort by severity (error first), then file, then line.
        sev_order = {"error": 0, "warning": 1, "note": 2}
        open_rows.sort(key=lambda c: (sev_order.get(c.severity, 9), c.file, c.line))
        parts.append(f"### Open action points ({len(open_rows)})")
        parts.append("")
        parts.append("| Severity | File | Line | Capability | Snippet |")
        parts.append("|---|---|---|---|---|")
        for c in open_rows[:max_rows_per_table]:
            parts.append(
                f"| {_SEVERITY_BADGE.get(c.severity, c.severity)} "
                f"| `{_md_escape_pipe(c.file)}` "
                f"| {c.line} "
                f"| `{c.capability_id}` "
                f"| {_md_snippet(c.snippet)} |"
            )
        if len(open_rows) > max_rows_per_table:
            parts.append("")
            parts.append(
                f"_…and {len(open_rows) - max_rows_per_table} more (see SARIF / JSON for the full list)._"
            )
        parts.append("")
        hinted = sorted({c.capability_id for c in open_rows if remediation_for(c.capability_id)})
        if hinted:
            parts.append("**Remediation**")
            parts.append("")
            for cap in hinted:
                parts.append(f"- `{cap}`: {_md_escape_pipe(remediation_for(cap) or '')}")
            parts.append("")

    if governed_rows:
        parts.append(f"<details><summary>Already governed ({len(governed_rows)})</summary>")
        parts.append("")
        parts.append("| File | Line | Capability |")
        parts.append("|---|---|---|")
        for c in governed_rows[:max_rows_per_table]:
            parts.append(f"| `{_md_escape_pipe(c.file)}` | {c.line} | `{c.capability_id}` |")
        if len(governed_rows) > max_rows_per_table:
            parts.append("")
            parts.append(f"_…and {len(governed_rows) - max_rows_per_table} more._")
        parts.append("")
        parts.append("</details>")
        parts.append("")

    if suppressed_rows:
        parts.append(
            f"<details><summary>Suppressed via <code># strix: allow</code> ({len(suppressed_rows)})</summary>"
        )
        parts.append("")
        parts.append("| File | Line | Capability | Reason |")
        parts.append("|---|---|---|---|")
        for c in suppressed_rows[:max_rows_per_table]:
            reason = (c.suppressed_reason or "")[:80]
            parts.append(
                f"| `{_md_escape_pipe(c.file)}` "
                f"| {c.line} "
                f"| `{c.capability_id}` "
                f"| {_md_escape_pipe(reason)} |"
            )
        parts.append("")
        parts.append("</details>")
        parts.append("")

    foot_bits = []
    if sha:
        foot_bits.append(f"commit `{sha[:7]}`")
    foot_bits.append("policy: `.solo.toml [govern.policy]`")
    parts.append(f"<sub>Scanned by `solo govern scan` · {' · '.join(foot_bits)}.</sub>")

    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Standalone CLI (also reachable as `python -m solo_builder.action_scanner`)
# ---------------------------------------------------------------------------


def _format_human(candidates: list[Candidate]) -> str:
    if not candidates:
        return (
            "No action-point candidates found.\n"
            "Mutation patterns: payments, db deletes, s3 deletes, email/SMS,\n"
            "filesystem deletes, schema migrations.\n"
            "AI patterns (--include-ai): provider calls, tool-use, agent\n"
            "frameworks, RAG/retrieval.\n"
            "If you have a specific function in mind, point me at it."
        )
    lines = []
    for i, c in enumerate(candidates, start=1):
        if c.suppressed:
            tag = "suppressed"
        elif c.governed:
            tag = "governed"
        else:
            tag = "open"
        lines.append(
            f"{i}. [{c.severity}/{c.kind}/{tag}] {c.file}:{c.line}  ({c.capability_id})\n"
            f"   {c.snippet.strip()}"
        )
        hint = remediation_for(c.capability_id)
        if hint:
            lines.append(f"   remediation: {hint}")
    return "\n".join(lines)


# ---- Document-store discovery (P0 correction, 2026-12-16) -------------------
#
# Discovery only. This pass finds writes to document-store references by static
# name binding inside one JavaScript/TypeScript file, plus the chain form
# ``<expr>.doc(...).set(...)``. It reports what it cannot resolve as UNRESOLVED
# instead of dropping it. Nothing here shows a detected write is governed: every
# candidate stays ``governance_status="OPEN"``, and the register is read as an
# untrusted list of declarations, never as evidence. See
# ``DOCUMENT_STORE_NOT_ESTABLISHED`` for what this pass does not cover.

DOCUMENT_STORE_SCHEMA = "solo.document_store_discovery/v1"
DOCUMENT_STORE_NOT_ESTABLISHED: tuple[str, ...] = (
    "writes through a document reference passed in as a parameter or argument are not followed; "
    "they are listed as UNRESOLVED where the reference is visible",
    "writes whose receiver is computed at runtime (for example obj[key].set) are listed as UNRESOLVED, not resolved",
    "a shared boundary is recognised only when the document path is exactly one parameter of the function",
    "helper calls are matched by the names of boundary functions defined in the scanned tree; calls through other names are not",
    "function extents are found by brace matching, which does not account for braces inside string literals",
    "whether any detected write is governed at runtime; discovery is not enforcement evidence",
)
DOCUMENT_STORE_POLICY_OVERLAY: dict[str, str] = {"database.write.*": "warning"}

_DOC_WRITE_RE = re.compile(r"\.\s*(set|update|delete|create)\s*\(")
_DOC_BIND_RE = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])")
_DOC_IDENT = r"[A-Za-z_$][\w$]*"
_DOC_FUNC_RES = (
    re.compile(r"\bfunction\s+(" + _DOC_IDENT + r")\s*\(([^)]*)\)\s*\{"),
    re.compile(
        r"(" + _DOC_IDENT + r"(?:\s*\.\s*" + _DOC_IDENT + r")*)\s*=\s*function\s*\w*\s*\(([^)]*)\)\s*\{"
    ),
)
_DOC_REGISTER_RE = re.compile(r"\bid:\s*'([A-Z]+-\d+)'.*?\bwhere:\s*'([^']*)'")
_DOC_JS_EXTS = _JS


def _doc_close_paren(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _doc_open_paren(text: str, close_idx: int) -> int:
    depth = 0
    for i in range(close_idx, -1, -1):
        if text[i] == ")":
            depth += 1
        elif text[i] == "(":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _doc_close_brace(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _doc_in_literal(text: str, pos: int) -> bool:
    """True when ``pos`` sits inside a string literal or a ``//`` comment on its line.

    Approximate: it does not track template literals that span lines, and it is
    reported as a limit in DOCUMENT_STORE_NOT_ESTABLISHED.
    """
    line_start = text.rfind("\n", 0, pos) + 1
    quote = None
    i = line_start
    while i < pos:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"`":
            quote = c
        elif c == "/" and text[i : i + 2] == "//":
            return True
        i += 1
    return quote is not None


def _doc_functions(text: str) -> list[dict]:
    out: list[dict] = []
    for rx in _DOC_FUNC_RES:
        for m in rx.finditer(text):
            params = [p.split("=")[0].strip() for p in m.group(2).split(",") if p.strip()]
            brace = m.end() - 1
            out.append(
                {
                    "name": m.group(1).split(".")[-1].strip(),
                    "params": params,
                    "start": brace,
                    "end": _doc_close_brace(text, brace),
                }
            )
    return out


def _doc_chain(funcs: list[dict], pos: int) -> list[str]:
    """Names of every function enclosing ``pos``, innermost first."""
    inside = sorted(
        (f for f in funcs if f["start"] < pos <= f["end"]), key=lambda f: f["start"], reverse=True
    )
    return [f["name"] for f in inside] or ["<top-level>"]


def _doc_innermost(funcs: list[dict], pos: int) -> dict | None:
    inside = [f for f in funcs if f["start"] < pos <= f["end"]]
    return max(inside, key=lambda f: f["start"]) if inside else None


def _doc_bindings(text: str, funcs: list[dict]) -> list[dict]:
    """Every assignment to a bare name, with the function scope it sits in.

    ``target`` is the argument of a ``.doc(...)`` call on the same statement, or
    None when the assignment binds something else.
    """
    out: list[dict] = []
    for m in _DOC_BIND_RE.finditer(text):
        pos = m.start(1)
        scope = _doc_innermost(funcs, pos)
        eol = min(
            (i for i in (text.find(";", m.end()), text.find("\n", m.end())) if i != -1), default=len(text)
        )
        rhs = text[m.end() : eol]
        target = None
        idx = rhs.find(".doc(")
        if idx != -1:
            open_idx = m.end() + idx + len(".doc")
            close_idx = _doc_close_paren(text, open_idx)
            if close_idx != -1:
                target = text[open_idx + 1 : close_idx].strip()
        out.append({"name": m.group(1), "pos": pos, "scope": scope, "target": target})
    return out


def _doc_scope_key(binding: dict) -> int | None:
    return binding["scope"]["start"] if binding["scope"] else None


def _doc_alias_for(bindings: list[dict], name: str, write_pos: int, funcs: list[dict]) -> dict | None:
    """Resolve ``name`` at ``write_pos`` to a document binding, innermost scope first.

    The nearest scope that binds ``name`` decides. If that scope also assigns
    something other than a document reference to it, the name is ambiguous there
    and is not resolved; it is never borrowed from an outer scope.
    """
    enclosing = sorted((f["start"] for f in funcs if f["start"] < write_pos <= f["end"]), reverse=True)
    for key in [*enclosing, None]:
        here = [b for b in bindings if b["name"] == name and _doc_scope_key(b) == key]
        if not here:
            continue
        if any(b["target"] is None for b in here):
            return None
        return here[0]
    return None


def _doc_resolve_writes(rel: str, text: str) -> list[dict]:
    funcs = _doc_functions(text)
    bindings = _doc_bindings(text, funcs)
    lines = text.splitlines()
    out: list[dict] = []

    _current_verb: list[str | None] = [None]  # set by the write loop below

    def record(
        pos: int,
        status: str,
        via: str,
        target: str | None,
        binding_pos: int | None,
        reason: str | None = None,
    ):
        line = text.count("\n", 0, pos) + 1
        writer = _doc_innermost(funcs, pos)
        owner = _doc_innermost(funcs, binding_pos) if binding_pos is not None else writer
        boundary = bool(owner and target is not None and target in owner["params"] and status == "resolved")
        out.append(
            {
                "file": rel,
                "line": line,
                "snippet": lines[line - 1].rstrip() if 0 < line <= len(lines) else "",
                "status": status,
                "via": via,
                "target": target,
                "reason": reason,
                "enclosing": writer["name"] if writer else "<top-level>",
                "enclosing_chain": _doc_chain(funcs, pos),
                "class": ("boundary" if boundary else "business") if status == "resolved" else "unresolved",
                "boundary_function": (owner["name"] if boundary and owner else None),
                "verb": _current_verb[0],
            }
        )

    for m in _DOC_WRITE_RE.finditer(text):
        if _doc_in_literal(text, m.start()):
            continue
        _current_verb[0] = m.group(1)
        j = m.start() - 1
        while j >= 0 and text[j].isspace():
            j -= 1
        if j < 0:
            continue
        if text[j] == ")":
            op = _doc_open_paren(text, j)
            if op < 0 or not re.search(r"(?:^|[^\w$])doc\s*$", text[:op]):
                continue  # e.g. new Map().set(...): not a document reference
            record(m.start(), "resolved", "chain", text[op + 1 : j].strip(), None)
        elif text[j] == "]":
            record(m.start(), "unresolved", "computed receiver", None, None, "receiver computed at runtime")
        else:
            k = j
            while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
                k -= 1
            name = text[k + 1 : j + 1]
            if not name or (k >= 0 and text[k] == "."):
                continue  # a property such as S.ref.set is not a bare alias
            info = _doc_alias_for(bindings, name, m.start(), funcs)
            if info is not None:
                record(m.start(), "resolved", f"alias {name}", info["target"], info["pos"])

    for b in bindings:
        if b["target"] is None:
            continue
        scope_start = b["scope"]["start"] if b["scope"] else 0
        scope_end = b["scope"]["end"] if b["scope"] else len(text) - 1
        if _doc_alias_for(bindings, b["name"], scope_start + 1, funcs) is None:
            continue
        for ref in re.finditer(
            r"[(,\[]\s*" + re.escape(b["name"]) + r"\s*[,)\]]", text[scope_start:scope_end]
        ):
            record(
                scope_start + ref.start(),
                "unresolved",
                f"alias {b['name']} passed as an argument",
                None,
                None,
                "document reference passed to another function; not followed",
            )
    return out


def _doc_helper_calls(rel: str, text: str, boundary_names: set[str]) -> list[dict]:
    if not boundary_names:
        return []
    funcs = _doc_functions(text)
    lines = text.splitlines()
    pat = re.compile(
        r"(?<![\w$])((?:[\w$]+\s*\.\s*)*)(" + "|".join(sorted(map(re.escape, boundary_names))) + r")\s*\("
    )
    out: list[dict] = []
    for m in pat.finditer(text):
        if _doc_in_literal(text, m.start()):
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        line = lines[line_no - 1]
        if re.search(r"\bfunction\s+" + re.escape(m.group(2)) + r"\b|=\s*function", line):
            continue  # the definition itself, not a call
        writer = _doc_innermost(funcs, m.start())
        out.append(
            {
                "file": rel,
                "line": line_no,
                "snippet": line.rstrip(),
                "status": "resolved",
                "via": f"helper {m.group(2)}",
                "target": None,
                "reason": None,
                "enclosing": writer["name"] if writer else "<top-level>",
                "enclosing_chain": _doc_chain(funcs, m.start()),
                "class": "helper_call",
                "boundary_function": m.group(2),
            }
        )
    return out


def _doc_register_claims(root: Path) -> list[dict]:
    claims: list[dict] = []
    for src in _iter_source_files(root):
        if src.suffix.lower() not in _DOC_JS_EXTS or _is_test_path(str(src.relative_to(root))):
            continue
        text = src.read_text(encoding="utf-8", errors="replace")
        if "id: '" not in text:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            m = _DOC_REGISTER_RE.search(line)
            if not m:
                continue
            where = m.group(2)
            fm = re.match(r"\s*(\S+\.(?:js|jsx|mjs|ts|tsx|py))\b", where)
            fn = re.search(r"(" + _DOC_IDENT + r")\s*\(\s*\)", where)
            claims.append(
                {
                    "id": m.group(1),
                    "where": where,
                    "file": fm.group(1) if fm else None,
                    "function": fn.group(1) if fn else None,
                    "register_file": str(src.relative_to(root)),
                    "register_line": lineno,
                }
            )
    return claims


def scan_document_stores(root: Path, *, policy: Policy | None = None) -> dict:
    """Discover document-store writes and reconcile them with the in-tree register.

    Returns a report dict (schema ``DOCUMENT_STORE_SCHEMA``). ``candidates`` are
    ``Candidate`` objects, all ``governance_status="OPEN"``. ``register`` lists the
    declarations found, each with a reconciliation status; those statuses describe
    whether a declaration matches a detection, not whether anything is governed.
    """
    active = Policy.from_dict(DOCUMENT_STORE_POLICY_OVERLAY) if policy is None else policy
    writes: list[dict] = []
    for src in _iter_source_files(root):
        if src.suffix.lower() not in _DOC_JS_EXTS:
            continue
        rel = str(src.relative_to(root))
        if _is_test_path(rel):
            continue
        writes.extend(
            {**w, "rel": rel}
            for w in _doc_resolve_writes(rel, src.read_text(encoding="utf-8", errors="replace"))
        )

    boundary_names = {w["boundary_function"] for w in writes if w["class"] == "boundary"}
    helpers: list[dict] = []
    for src in _iter_source_files(root):
        if src.suffix.lower() not in _DOC_JS_EXTS:
            continue
        rel = str(src.relative_to(root))
        if _is_test_path(rel):
            continue
        helpers.extend(
            _doc_helper_calls(rel, src.read_text(encoding="utf-8", errors="replace"), boundary_names)
        )

    sites = [w for w in writes if w["status"] == "resolved"] + helpers
    unresolved = [w for w in writes if w["status"] == "unresolved"]

    claims = _doc_register_claims(root)
    claimed: set[int] = set()
    register: list[dict] = []
    for c in claims:
        matched: list[int] = []
        if not c["file"] or not c["function"]:
            status = "declared_unparseable"
        elif not (root / c["file"]).is_file():
            status = "declared_location_missing"
        else:
            matched = [
                i
                for i, s in enumerate(sites)
                if s["file"] == c["file"] and c["function"] in s["enclosing_chain"]
            ]
            status = "declared_and_detected" if matched else "declared_not_detected_at_location"
            claimed.update(matched)
        register.append(
            {
                **c,
                "status": status,
                "detected_sites": [f"{sites[i]['file']}:{sites[i]['line']}" for i in matched],
            }
        )
    undeclared = [i for i in range(len(sites)) if i not in claimed]

    candidates: list[Candidate] = []
    for w in sites + unresolved:
        capability = (
            f"database.write.{w['class']}" if w["class"] != "unresolved" else "database.write.unresolved"
        )
        candidates.append(
            Candidate(
                file=w["rel"] if "rel" in w else w["file"],
                line=w["line"],
                snippet=w["snippet"],
                kind="mutation",
                category="document-store",
                verb=w.get("verb"),
                capability_id=capability,
                confidence="high" if w["status"] == "resolved" else "medium",
                governed=False,
                governance_status="OPEN",
            )
        )
    for cand in candidates:
        cand.severity = active.severity_for(cand.capability_id)

    return {
        "schema": DOCUMENT_STORE_SCHEMA,
        "counts": {
            "resolved_writes": sum(1 for w in writes if w["status"] == "resolved"),
            "boundary": sum(1 for w in writes if w["class"] == "boundary"),
            "business": sum(1 for w in writes if w["class"] == "business"),
            "helper_calls": len(helpers),
            "unresolved": len(unresolved),
            "register_entries": len(register),
            "register_unmatched": sum(1 for r in register if r["status"] != "declared_and_detected"),
            "detected_undeclared": len(undeclared),
        },
        "candidates": candidates,
        "sites": [{k: v for k, v in s.items() if k != "rel"} for s in sites],
        "unresolved": [{k: v for k, v in u.items() if k != "rel"} for u in unresolved],
        "register": register,
        "detected_undeclared": [f"{sites[i]['file']}:{sites[i]['line']}" for i in undeclared],
        "governance_status": "OPEN for every candidate; discovery is not enforcement evidence",
        "not_established": list(DOCUMENT_STORE_NOT_ESTABLISHED),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=("Scan for governance-relevant action points (irreversible mutations and AI surfaces).")
    )
    parser.add_argument("--root", default=".", help="Repository root to scan (default: cwd).")
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif", "markdown"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Shortcut for --format json (preserved for back-compat).",
    )
    parser.add_argument("--limit", type=int, default=50, help="Maximum candidates to return (default: 50).")
    parser.add_argument(
        "--include-ai",
        action="store_true",
        help="Include AI surfaces (provider calls, tool-use, agent frameworks, retrieval).",
    )
    parser.add_argument(
        "--only-ai",
        action="store_true",
        help="Only AI surfaces — exclude mutation patterns.",
    )
    parser.add_argument(
        "--include-deps",
        action="store_true",
        help="Also scan pyproject.toml / requirements*.txt / package.json for AI SDK packages.",
    )
    parser.add_argument(
        "--document-stores",
        action="store_true",
        help=(
            "Also discover document-store writes (database.write.*) in JavaScript/TypeScript, "
            "classified as shared boundary, business, helper call, or unresolved. Discovery only: "
            "not enforcement evidence."
        ),
    )
    parser.add_argument(
        "--document-store-report",
        metavar="PATH",
        help="Write the document-store discovery report (JSON, includes register reconciliation) to PATH.",
    )
    parser.add_argument(
        "--exclude-governed",
        action="store_true",
        help="Exclude candidates whose call site appears already wrapped with governed_action().",
    )
    parser.add_argument(
        "--exclude-paths",
        nargs="+",
        default=None,
        metavar="GLOB",
        help="One or more fnmatch globs; matching files are skipped.",
    )
    parser.add_argument(
        "--since",
        metavar="REF",
        help="Diff mode: return only candidates introduced since git REF (e.g. 'main').",
    )
    parser.add_argument(
        "--fail-on-open",
        action="store_true",
        help="Exit non-zero (5) if any error-severity ungoverned candidate is in scope.",
    )
    parser.add_argument(
        "--min-governed-ratio",
        type=float,
        default=None,
        metavar="N",
        help="Exit non-zero (6) if (governed+suppressed)/total < N. Range [0.0, 1.0].",
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 3

    include_mutations = not args.only_ai
    include_ai = args.include_ai or args.only_ai
    output_format = "json" if args.json else args.format

    if args.since:
        try:
            candidates = scan_diff(
                root,
                args.since,
                limit=args.limit,
                include_mutations=include_mutations,
                include_ai=include_ai,
                include_deps=args.include_deps,
                include_governed=not args.exclude_governed,
                exclude_paths=args.exclude_paths,
            )
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 4
    else:
        candidates = scan(
            root,
            limit=args.limit,
            include_mutations=include_mutations,
            include_ai=include_ai,
            include_deps=args.include_deps,
            include_governed=not args.exclude_governed,
            exclude_paths=args.exclude_paths,
            include_document_stores=args.document_stores,
        )
    if args.document_store_report:
        report = scan_document_stores(root)
        Path(args.document_store_report).write_text(
            json.dumps(
                {k: v for k, v in report.items() if k != "candidates"},
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )

    if output_format == "sarif":
        print(json.dumps(to_sarif(candidates), indent=2))
    elif output_format == "markdown":
        print(to_markdown(candidates, since_ref=args.since))
    elif output_format == "json":
        print(json.dumps([candidate_to_dict(c) for c in candidates], indent=2))
    else:
        print(_format_human(candidates))

    summary = summarize(candidates)
    if args.fail_on_open and summary.blocking_count > 0:
        return 5
    if args.min_governed_ratio is not None and coverage_ratio(summary) < args.min_governed_ratio:
        return 6
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
