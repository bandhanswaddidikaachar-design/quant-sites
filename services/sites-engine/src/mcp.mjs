/**
 * Scoped Quanti AI `/mcp` Server + Consent Sheet Write-Gate for QuantSites (ADR-025 / ADR-027).
 *
 * Security invariants:
 *   - Org is ALWAYS derived from the verified delegated token, NEVER from tool arguments.
 *   - Write tools (`sites.page.propose_draft_blocks`, `sites.page.publish`) require
 *     a valid single-use `X-Quant-Consent` grant minted by the Consent Sheet with
 *     exact `user_id + org_id + tool + sha256(canonicalJson(args))` match and TTL <= 5m.
 *   - `sites.page.propose_draft_blocks` writes ONLY to draft state; it NEVER publishes.
 *   - `sites.page.publish` NEVER auto-publishes without BOTH step-up MFA (`urn:quant:mfa`)
 *     AND explicit `user_confirmed_publish: true` on the human-signed Consent Sheet grant.
 *   - Every allowed and denied invocation is recorded in immutable `mcp_audit_log`.
 */

import { getPage, listPages, publishPage, updateDraft } from "./cms.mjs";
import { withTransaction } from "./store.mjs";
import {
  assertNonEmptyString,
  canonicalJson,
  httpError,
  newId,
  nowIso,
  randomHex,
  sha256Hex,
} from "./util.mjs";

const CONSENT_TTL_MS = 5 * 60 * 1000;
const STEP_UP_ACR = "urn:quant:mfa";

export const MCP_TOOLS = [
  {
    name: "sites.pages.list",
    description: "List pages across the caller's organization (read-only).",
    type: "read",
    required_scope: "sites.read",
    consent_required: false,
    step_up_required: false,
    inputSchema: {
      type: "object",
      properties: {
        site_id: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "sites.pages.get",
    description: "Get a page's current draft block tree and active published version metadata.",
    type: "read",
    required_scope: "sites.read",
    consent_required: false,
    step_up_required: false,
    inputSchema: {
      type: "object",
      required: ["site_id", "page_id"],
      properties: {
        site_id: { type: "string" },
        page_id: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "sites.page.propose_draft_blocks",
    description:
      "Propose and save draft page blocks for user review. Write-gated via Consent Sheet; modifies DRAFT only and never auto-publishes to production.",
    type: "write",
    required_scope: "sites.write",
    consent_required: true,
    step_up_required: false,
    inputSchema: {
      type: "object",
      required: ["site_id", "page_id", "blocks"],
      properties: {
        site_id: { type: "string" },
        page_id: { type: "string" },
        title: { type: "string" },
        seo: { type: "object" },
        blocks: { type: "array" },
        proposal_note: { type: "string" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "sites.page.publish",
    description:
      "Publish a page draft to production as an immutable version. Strictly fail-closed: requires step-up MFA and explicit human confirmation on the Consent Sheet.",
    type: "write",
    required_scope: "sites.write",
    consent_required: true,
    step_up_required: true,
    inputSchema: {
      type: "object",
      required: ["site_id", "page_id"],
      properties: {
        site_id: { type: "string" },
        page_id: { type: "string" },
        note: { type: "string" },
      },
      additionalProperties: false,
    },
  },
];

const TOOL_MAP = new Map(MCP_TOOLS.map((t) => [t.name, t]));

/**
 * Mints a single-use, args-bound Consent Sheet grant for an MCP write tool.
 */
export function createConsentGrant(db, actor, input, { now = Date.now() } = {}) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  const toolName = assertNonEmptyString(input.tool, "tool", 128);
  const toolDef = TOOL_MAP.get(toolName);
  if (!toolDef || !toolDef.consent_required) {
    throw httpError(400, "INVALID_CONSENT_TOOL", `Tool "${toolName}" is not a consent-gated write tool`);
  }

  const toolArgs =
    input.arguments && typeof input.arguments === "object" && !Array.isArray(input.arguments)
      ? input.arguments
      : null;
  if (!toolArgs) {
    throw httpError(400, "INVALID_CONSENT_ARGS", "arguments object is required to bind consent grant");
  }

  const diffSummary = assertNonEmptyString(
    input.diff_summary || `Consent for ${toolName}`,
    "diff_summary",
    1000,
  );
  const userConfirmedPublish = Boolean(input.user_confirmed_publish);
  const stepUpVerified = actor.acr === STEP_UP_ACR;

  if (toolName === "sites.page.publish") {
    if (!userConfirmedPublish) {
      throw httpError(
        403,
        "USER_PUBLISH_CONFIRMATION_REQUIRED",
        "Publishing to production requires explicit user_confirmed_publish: true from the Consent Sheet",
      );
    }
    if (!stepUpVerified) {
      throw httpError(
        403,
        "STEP_UP_REQUIRED",
        `Minting a publish consent grant requires step-up authentication (${STEP_UP_ACR})`,
      );
    }
  }

  const consentId = newId("cgrant");
  const consentToken = `qsc_${randomHex(24)}`;
  const tokenSha256 = sha256Hex(consentToken);
  const argsSha256 = sha256Hex(canonicalJson(toolArgs));
  const ttlMs =
    Number.isInteger(input.ttl_seconds) && input.ttl_seconds > 0 && input.ttl_seconds <= 300
      ? input.ttl_seconds * 1000
      : CONSENT_TTL_MS;
  const createdAt = nowIso(now);
  const expiresAt = nowIso(now + ttlMs);

  db.prepare(
    `INSERT INTO consent_grants (
      id, org_id, user_id, tool, token_sha256, args_sha256, diff_summary,
      user_confirmed_publish, step_up_verified, expires_at, consumed_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
  ).run(
    consentId,
    orgId,
    userId,
    toolName,
    tokenSha256,
    argsSha256,
    diffSummary,
    userConfirmedPublish ? 1 : 0,
    stepUpVerified ? 1 : 0,
    expiresAt,
    createdAt,
  );

  return {
    consent_id: consentId,
    consent_token: consentToken,
    tool: toolName,
    args_sha256: argsSha256,
    user_confirmed_publish: userConfirmedPublish,
    step_up_verified: stepUpVerified,
    expires_at: expiresAt,
  };
}

function recordAudit(db, { traceId, orgId, userId, tool, argsSha256, consentId, status, errorCode, latencyMs }) {
  db.prepare(
    `INSERT INTO mcp_audit_log (
      id, trace_id, org_id, user_id, tool, args_sha256, consent_id,
      status, error_code, latency_ms, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    newId("maud"),
    traceId,
    orgId,
    userId,
    tool,
    argsSha256,
    consentId ?? null,
    status,
    errorCode ?? "",
    Math.max(0, Math.round(latencyMs)),
    nowIso(),
  );
}

function consumeConsentGrant(db, { actor, toolName, argsSha256, consentToken, now }) {
  if (typeof consentToken !== "string" || consentToken.trim().length === 0) {
    throw httpError(
      403,
      "CONSENT_REQUIRED",
      `Write tool "${toolName}" requires a valid X-Quant-Consent grant from the Consent Sheet`,
    );
  }

  const tokenHash = sha256Hex(consentToken.trim());

  return withTransaction(db, () => {
    const grant = db
      .prepare("SELECT * FROM consent_grants WHERE token_sha256 = ?")
      .get(tokenHash);

    if (!grant) {
      throw httpError(403, "INVALID_CONSENT_GRANT", "Consent grant not found or invalid");
    }
    if (grant.org_id !== actor.org_id || grant.user_id !== actor.user_id) {
      throw httpError(403, "CONSENT_PRINCIPAL_MISMATCH", "Consent grant does not belong to caller");
    }
    if (grant.tool !== toolName) {
      throw httpError(403, "CONSENT_TOOL_MISMATCH", `Consent grant is bound to "${grant.tool}", not "${toolName}"`);
    }
    if (grant.consumed_at !== null) {
      throw httpError(409, "CONSENT_ALREADY_USED", "Consent grant is single-use and has already been consumed");
    }
    if (Date.parse(grant.expires_at) <= now) {
      throw httpError(403, "CONSENT_EXPIRED", "Consent grant has expired");
    }
    if (grant.args_sha256 !== argsSha256) {
      throw httpError(
        403,
        "CONSENT_ARGS_MISMATCH",
        "Tool arguments do not match the Consent Sheet hash (tampering rejected)",
      );
    }

    if (toolName === "sites.page.publish") {
      if (grant.user_confirmed_publish !== 1) {
        throw httpError(
          403,
          "USER_PUBLISH_CONFIRMATION_REQUIRED",
          "Auto-publish is forbidden; explicit human publish confirmation is required",
        );
      }
      if (actor.acr !== STEP_UP_ACR || grant.step_up_verified !== 1) {
        throw httpError(
          403,
          "STEP_UP_REQUIRED",
          `Production publish via MCP requires step-up MFA (${STEP_UP_ACR})`,
        );
      }
    }

    const ts = nowIso(now);
    const updateRes = db
      .prepare("UPDATE consent_grants SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL")
      .run(ts, grant.id);
    if (updateRes.changes !== 1) {
      throw httpError(409, "CONSENT_ALREADY_USED", "Consent grant was already consumed");
    }

    return grant;
  });
}

export function handleMcpRequest(db, actor, body, { consentToken = null, now = Date.now() } = {}) {
  const traceId = newId("trc");
  const jsonrpcId = body.id ?? null;

  if (body.method === "tools/list") {
    return {
      status: 200,
      payload: {
        jsonrpc: "2.0",
        id: jsonrpcId,
        result: {
          tools: MCP_TOOLS,
          trace_id: traceId,
        },
      },
    };
  }

  let toolName;
  let args;
  if (body.method === "tools/call") {
    toolName = body.params?.name;
    args = body.params?.arguments ?? {};
  } else if (typeof body.tool === "string") {
    toolName = body.tool;
    args = body.arguments ?? {};
  } else {
    throw httpError(400, "INVALID_MCP_REQUEST", "Expected JSON-RPC method 'tools/list' or 'tools/call'");
  }

  const startedAt = Date.now();
  const toolDef = TOOL_MAP.get(toolName);
  const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};
  const argsSha256 = sha256Hex(canonicalJson(safeArgs));
  let consentId = null;

  try {
    if (!toolDef) {
      throw httpError(404, "UNKNOWN_MCP_TOOL", `Unknown MCP tool: ${String(toolName)}`);
    }

    // Fail closed if caller tries to spoof another org in tool arguments
    if (safeArgs.org_id !== undefined && safeArgs.org_id !== actor.org_id) {
      throw httpError(
        403,
        "CROSS_TENANT_DENIED",
        "org_id is derived from the delegated token and cannot target another organization",
      );
    }

    // Scope enforcement
    if (!actor.scopes.includes(toolDef.required_scope)) {
      throw httpError(
        403,
        "INSUFFICIENT_SCOPE",
        `Tool "${toolName}" requires scope "${toolDef.required_scope}"`,
      );
    }

    // Step-up check before even checking/consuming consent on publish
    if (toolDef.step_up_required && actor.acr !== STEP_UP_ACR) {
      throw httpError(
        403,
        "STEP_UP_REQUIRED",
        `Tool "${toolName}" requires step-up MFA (${STEP_UP_ACR}) and explicit human confirmation`,
      );
    }

    // Fail-closed Consent Sheet enforcement on ALL write tools
    if (toolDef.consent_required) {
      const grant = consumeConsentGrant(db, {
        actor,
        toolName,
        argsSha256,
        consentToken,
        now,
      });
      consentId = grant.id;
    }

    let resultData;
    let summary;

    if (toolName === "sites.pages.list") {
      const siteId = typeof safeArgs.site_id === "string" ? safeArgs.site_id : null;
      const pages = listPages(db, actor.org_id, siteId).slice(0, 100);
      summary = `Listed ${pages.length} page(s) in org ${actor.org_id}.`;
      resultData = { pages };
    } else if (toolName === "sites.pages.get") {
      const siteId = assertNonEmptyString(safeArgs.site_id, "site_id", 128);
      const pageId = assertNonEmptyString(safeArgs.page_id, "page_id", 128);
      const page = getPage(db, actor.org_id, siteId, pageId);
      summary = `Loaded page "${page.title}" (${page.status}, draft rev ${page.draft_revision}).`;
      resultData = { page };
    } else if (toolName === "sites.page.propose_draft_blocks") {
      const siteId = assertNonEmptyString(safeArgs.site_id, "site_id", 128);
      const pageId = assertNonEmptyString(safeArgs.page_id, "page_id", 128);
      if (!Array.isArray(safeArgs.blocks)) {
        throw httpError(400, "INVALID_BLOCKS", "blocks array is required");
      }
      // Explicitly ignore any auto_publish flag — this tool NEVER publishes to prod.
      const updated = updateDraft(db, actor, siteId, pageId, {
        title: safeArgs.title,
        seo: safeArgs.seo,
        blocks: safeArgs.blocks,
      });
      summary = `Updated DRAFT revision ${updated.draft_revision} for page "${updated.title}". Production version unchanged (manual user publish required).`;
      resultData = {
        page: updated,
        published_to_prod: false,
        requires_user_publish_confirmation: true,
      };
    } else if (toolName === "sites.page.publish") {
      const siteId = assertNonEmptyString(safeArgs.site_id, "site_id", 128);
      const pageId = assertNonEmptyString(safeArgs.page_id, "page_id", 128);
      const published = publishPage(db, actor, siteId, pageId, {
        note: typeof safeArgs.note === "string" ? safeArgs.note : "User-confirmed MCP publish",
      });
      summary = `Published immutable version v${published.version.version_number} for page "${published.page.title}".`;
      resultData = {
        page: published.page,
        version: {
          id: published.version.id,
          version_number: published.version.version_number,
          content_sha256: published.version.content_sha256,
          created_at: published.version.created_at,
        },
      };
    }

    recordAudit(db, {
      traceId,
      orgId: actor.org_id,
      userId: actor.user_id,
      tool: toolName,
      argsSha256,
      consentId,
      status: "ALLOWED",
      errorCode: "",
      latencyMs: Date.now() - startedAt,
    });

    return {
      status: 200,
      payload: {
        jsonrpc: "2.0",
        id: jsonrpcId,
        result: {
          summary,
          data: resultData,
          links: [],
          trace_id: traceId,
          consent_id: consentId,
        },
      },
    };
  } catch (err) {
    const httpStatus = Number.isInteger(err?.status) ? err.status : 500;
    const errorCode = err?.code || "MCP_EXECUTION_ERROR";
    recordAudit(db, {
      traceId,
      orgId: actor.org_id,
      userId: actor.user_id,
      tool: String(toolName || "unknown"),
      argsSha256,
      consentId,
      status: httpStatus >= 500 ? "ERROR" : "DENIED",
      errorCode,
      latencyMs: Date.now() - startedAt,
    });

    return {
      status: httpStatus,
      payload: {
        jsonrpc: "2.0",
        id: jsonrpcId,
        error: {
          code: errorCode,
          message: err?.message || "MCP call denied",
          trace_id: traceId,
        },
      },
    };
  }
}

export function listMcpAuditLog(db, orgId) {
  return db
    .prepare(
      `SELECT id, trace_id, org_id, user_id, tool, args_sha256, consent_id, status, error_code, latency_ms, created_at
       FROM mcp_audit_log
       WHERE org_id = ?
       ORDER BY seq ASC`,
    )
    .all(orgId);
}
