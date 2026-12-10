/**
 * QuantSites Engine — Zero-Dependency Node 24 ESM HTTP & MCP Server (ADR-011, ADR-031).
 */

import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { URL } from "node:url";

import {
  createPage,
  createSite,
  exportPublishedPage,
  getPage,
  getSite,
  listPages,
  listPageVersions,
  listPublishEvents,
  listSites,
  publishPage,
  rollbackPage,
  updateDraft,
} from "./cms.mjs";
import {
  getCustomDomain,
  listCustomDomains,
  provisionCustomDomainTls,
  registerCustomDomain,
  verifyCustomDomainDns,
} from "./domains.mjs";
import { createConsentGrant, handleMcpRequest, listMcpAuditLog } from "./mcp.mjs";
import { openStore } from "./store.mjs";
import { verifyDelegatedToken } from "./tokens.mjs";
import { httpError } from "./util.mjs";

const MAX_BODY_BYTES = 1024 * 1024;

function applySecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-QuantSites-Engine", "sites-engine/0.1.0");
}

function sendJson(res, status, body, extraHeaders = {}) {
  applySecurityHeaders(res);
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "cache-control": "no-store",
  });
  res.end(payload);
}

function sendHtml(res, status, html, extraHeaders = {}) {
  applySecurityHeaders(res);
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; img-src https: data:; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  );
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(status, {
    "content-type": "text/html; charset=utf-8",
    "content-length": Buffer.byteLength(html),
    "cache-control": "public, max-age=60, immutable",
  });
  res.end(html);
}

function readJson(req) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        rejectPromise(httpError(413, "PAYLOAD_TOO_LARGE", "Request payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolvePromise({});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return rejectPromise(httpError(400, "INVALID_JSON", "JSON body must be an object"));
        }
        return resolvePromise(parsed);
      } catch {
        return rejectPromise(httpError(400, "INVALID_JSON", "Malformed JSON body"));
      }
    });
    req.on("error", rejectPromise);
  });
}

function sendError(res, err) {
  const status = Number.isInteger(err?.status) ? err.status : 500;
  const code = err?.code || "INTERNAL_ERROR";
  sendJson(res, status, {
    error: code,
    code,
    message: err?.message || "Unexpected error",
    ...(err?.details !== undefined ? { details: err.details } : {}),
  });
}

function extractActor(req, tokenSecret, nowFn) {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.toLowerCase().startsWith("bearer ")) {
    const token = authHeader.slice(7).trim();
    return verifyDelegatedToken(token, tokenSecret, { now: nowFn() });
  }
  throw httpError(401, "UNAUTHORIZED", "Missing Authorization: Bearer <QuantID token>");
}

export function createSitesEngineServer(options = {}) {
  const dbPath =
    options.dbPath ??
    process.env.QUANT_SITES_DB_PATH ??
    resolve(process.cwd(), "data/quant-sites-engine.sqlite");
  const db = openStore(dbPath);
  const tokenSecret =
    options.tokenSecret ??
    process.env.QUANT_SITES_TOKEN_SECRET ??
    randomBytes(32).toString("hex");
  const resolveTxt = options.resolveTxt;
  const issueTlsCert = options.issueTlsCert;
  const nowFn = options.nowFn ?? (() => Date.now());

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      const method = req.method || "GET";
      const path = url.pathname;

      // Health endpoint
      if (method === "GET" && path === "/healthz") {
        const modeRow = db.prepare("PRAGMA journal_mode;").get();
        return sendJson(res, 200, {
          status: "ok",
          service: "quant-sites-engine",
          sqlite_journal_mode: modeRow?.journal_mode ?? "unknown",
        });
      }

      // Scoped Quanti AI MCP endpoint (requires valid delegated token)
      if (method === "POST" && path === "/mcp") {
        const actor = extractActor(req, tokenSecret, nowFn);
        const body = await readJson(req);
        const consentToken =
          typeof req.headers["x-quant-consent"] === "string"
            ? req.headers["x-quant-consent"]
            : null;
        const result = handleMcpRequest(db, actor, body, {
          consentToken,
          now: nowFn(),
        });
        return sendJson(res, result.status, result.payload);
      }

      // All /v1/* endpoints require authenticated QuantID token
      const actor = extractActor(req, tokenSecret, nowFn);

      // Consent Sheet grant minting & audit
      if (method === "POST" && path === "/v1/consent/grants") {
        const body = await readJson(req);
        const grant = createConsentGrant(db, actor, body, { now: nowFn() });
        return sendJson(res, 201, grant);
      }

      if (method === "GET" && path === "/v1/mcp/audit") {
        const entries = listMcpAuditLog(db, actor.org_id);
        return sendJson(res, 200, { entries });
      }

      // Sites CRUD
      if (method === "POST" && path === "/v1/sites") {
        const body = await readJson(req);
        const site = createSite(db, actor, body);
        return sendJson(res, 201, { site });
      }

      if (method === "GET" && path === "/v1/sites") {
        const sites = listSites(db, actor.org_id);
        return sendJson(res, 200, { sites });
      }

      const siteMatch = /^\/v1\/sites\/([^/]+)$/.exec(path);
      if (siteMatch && method === "GET") {
        const site = getSite(db, actor.org_id, decodeURIComponent(siteMatch[1]));
        return sendJson(res, 200, { site });
      }

      // Pages collection under a site
      const pagesMatch = /^\/v1\/sites\/([^/]+)\/pages$/.exec(path);
      if (pagesMatch) {
        const siteId = decodeURIComponent(pagesMatch[1]);
        if (method === "POST") {
          const body = await readJson(req);
          const page = createPage(db, actor, siteId, body);
          return sendJson(res, 201, { page });
        }
        if (method === "GET") {
          getSite(db, actor.org_id, siteId);
          const pages = listPages(db, actor.org_id, siteId);
          return sendJson(res, 200, { pages });
        }
      }

      // Single page operations
      const pageMatch = /^\/v1\/sites\/([^/]+)\/pages\/([^/]+)$/.exec(path);
      if (pageMatch && method === "GET") {
        const page = getPage(
          db,
          actor.org_id,
          decodeURIComponent(pageMatch[1]),
          decodeURIComponent(pageMatch[2]),
        );
        return sendJson(res, 200, { page });
      }

      const draftMatch = /^\/v1\/sites\/([^/]+)\/pages\/([^/]+)\/draft$/.exec(path);
      if (draftMatch && method === "PUT") {
        const body = await readJson(req);
        const page = updateDraft(
          db,
          actor,
          decodeURIComponent(draftMatch[1]),
          decodeURIComponent(draftMatch[2]),
          body,
        );
        return sendJson(res, 200, { page });
      }

      const publishMatch = /^\/v1\/sites\/([^/]+)\/pages\/([^/]+)\/publish$/.exec(path);
      if (publishMatch && method === "POST") {
        const body = await readJson(req);
        const published = publishPage(
          db,
          actor,
          decodeURIComponent(publishMatch[1]),
          decodeURIComponent(publishMatch[2]),
          body,
        );
        return sendJson(res, 201, published);
      }

      const rollbackMatch = /^\/v1\/sites\/([^/]+)\/pages\/([^/]+)\/rollback$/.exec(path);
      if (rollbackMatch && method === "POST") {
        const body = await readJson(req);
        const rolled = rollbackPage(
          db,
          actor,
          decodeURIComponent(rollbackMatch[1]),
          decodeURIComponent(rollbackMatch[2]),
          body,
        );
        return sendJson(res, 200, rolled);
      }

      const versionsMatch = /^\/v1\/sites\/([^/]+)\/pages\/([^/]+)\/versions$/.exec(path);
      if (versionsMatch && method === "GET") {
        const siteId = decodeURIComponent(versionsMatch[1]);
        const pageId = decodeURIComponent(versionsMatch[2]);
        const versions = listPageVersions(db, actor.org_id, siteId, pageId);
        const events = listPublishEvents(db, actor.org_id, siteId, pageId);
        return sendJson(res, 200, { versions, events });
      }

      const exportMatch = /^\/v1\/sites\/([^/]+)\/pages\/([^/]+)\/export$/.exec(path);
      if (exportMatch && method === "GET") {
        const siteId = decodeURIComponent(exportMatch[1]);
        const pageId = decodeURIComponent(exportMatch[2]);
        const format = (url.searchParams.get("format") || "bundle").toLowerCase();
        const versionParam = url.searchParams.get("version");
        const ver = exportPublishedPage(db, actor.org_id, siteId, pageId, {
          versionNumber: versionParam !== null ? Number(versionParam) : undefined,
        });

        if (format === "html") {
          return sendHtml(res, 200, ver.rendered_html, {
            ETag: `"${ver.content_sha256}"`,
            "X-QuantSites-Version": String(ver.version_number),
          });
        }
        if (format === "json") {
          return sendJson(res, 200, JSON.parse(ver.canonical_json), {
            ETag: `"${ver.content_sha256}"`,
            "X-QuantSites-Version": String(ver.version_number),
          });
        }
        return sendJson(
          res,
          200,
          {
            version_id: ver.id,
            version_number: ver.version_number,
            content_sha256: ver.content_sha256,
            canonical_json: ver.canonical_json,
            rendered_html: ver.rendered_html,
          },
          { ETag: `"${ver.content_sha256}"` },
        );
      }

      // Custom Domains DNS/TXT -> TLS state machine
      const domainsMatch = /^\/v1\/sites\/([^/]+)\/domains$/.exec(path);
      if (domainsMatch) {
        const siteId = decodeURIComponent(domainsMatch[1]);
        if (method === "POST") {
          const body = await readJson(req);
          const domain = registerCustomDomain(db, actor, siteId, body);
          return sendJson(res, 201, { domain });
        }
        if (method === "GET") {
          const domains = listCustomDomains(db, actor.org_id, siteId);
          return sendJson(res, 200, { domains });
        }
      }

      const domainMatch = /^\/v1\/sites\/([^/]+)\/domains\/([^/]+)$/.exec(path);
      if (domainMatch && method === "GET") {
        const domain = getCustomDomain(
          db,
          actor.org_id,
          decodeURIComponent(domainMatch[1]),
          decodeURIComponent(domainMatch[2]),
        );
        return sendJson(res, 200, { domain });
      }

      const verifyDomainMatch = /^\/v1\/sites\/([^/]+)\/domains\/([^/]+)\/verify$/.exec(path);
      if (verifyDomainMatch && method === "POST") {
        const result = await verifyCustomDomainDns(
          db,
          actor,
          decodeURIComponent(verifyDomainMatch[1]),
          decodeURIComponent(verifyDomainMatch[2]),
          { resolveTxt },
        );
        return sendJson(res, 200, result);
      }

      const tlsDomainMatch = /^\/v1\/sites\/([^/]+)\/domains\/([^/]+)\/provision-tls$/.exec(path);
      if (tlsDomainMatch && method === "POST") {
        const result = await provisionCustomDomainTls(
          db,
          actor,
          decodeURIComponent(tlsDomainMatch[1]),
          decodeURIComponent(tlsDomainMatch[2]),
          { issueTlsCert, now: nowFn() },
        );
        return sendJson(res, 200, result);
      }

      return sendJson(res, 404, {
        error: "NOT_FOUND",
        code: "NOT_FOUND",
        message: `Route ${method} ${path} not found`,
      });
    } catch (err) {
      return sendError(res, err);
    }
  });

  return {
    server,
    db,
    tokenSecret,
    close() {
      return new Promise((resolveClose) => {
        server.close(() => {
          db.close();
          resolveClose();
        });
      });
    },
  };
}
