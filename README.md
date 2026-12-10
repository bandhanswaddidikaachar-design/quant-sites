# QuantSites (`quant-sites`)

Standalone Multi-Tenant Headless CMS, Visual Block-Tree Site Builder, Immutable Versioned Publish Pipeline, Custom Domain DNS/TLS Provisioning Engine, and Consent-Gated Quanti AI MCP Server for Quantrinity.

Built strictly outside `quant-platform` per **ADR-031**, licensed under **MIT**, and aligned with strictly permissive upstreams (**Payload CMS** MIT and **storytold/craft-anything** Apache-2.0 — zero proprietary or fair-source backend services).

## Core Capabilities (`services/sites-engine`)

1. **Zero-Dependency Node 24 ESM + `node:sqlite` WAL + Isolated Postgres DDL (`db/001_sites_schema.sql`)**:
   - Zero external runtime npm packages; uses Node.js 24 built-ins only (`node:http`, `node:crypto`, `node:sqlite`, `node:dns/promises`, `node:fs`, `node:path`, `node:url`) per **ADR-011**.
   - SQLite runs with `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, `PRAGMA foreign_keys = ON`, and `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers on `publish_versions`, `publish_events`, `domain_events`, and `mcp_audit_log`.
   - Isolated PostgreSQL schema `quant_sites` with `ENABLE ROW LEVEL SECURITY` scoped by `app.current_org` and zero cross-schema foreign keys.

2. **Multi-Tenant Site & Block-Tree CMS with Immutable Versioned Publishes (`draft -> published -> instant rollback`)**:
   - Strict `org_id` tenant scoping on every read and write (cross-tenant access fails closed).
   - Typed nested block-tree model (`hero`, `section`, `columns`, `feature_grid`, `rich_text`, `heading`, `paragraph`, `image`, `cta_button`, `quote`, `list`, `code_block`, `divider`, `form`) with responsive breakpoint overrides (`desktop`, `tablet`, `mobile`).
   - Publishing snapshots the validated, sanitized block tree into an immutable `publish_versions` record with monotonic `version_number` and deterministic `content_sha256`.
   - Instant rollback repoints the live published pointer to any prior immutable version for that page without mutating historical snapshots.

3. **Deterministic Static HTML & Canonical JSON Export with XSS/Script Sanitization**:
   - Strict allowlist rich-text HTML sanitizer strips executable tags (`<script>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`, `<math>`, `<style>`, etc.), all `on*` event handlers, dangerous attributes, and unsafe URL schemes (`javascript:`, `vbscript:`, `data:`, including entity-encoded and whitespace-obfuscated variants).
   - Canonical sorted-key JSON serialization + deterministic HTML5 static export with CSP meta headers and SHA-256 content hashes.

4. **Custom Domain DNS/TXT Ownership Verification & TLS Provisioning State Machine**:
   - Strict state transitions: `PENDING_DNS -> VERIFIED -> ACTIVE_TLS`.
   - Generates cryptographic `_quant-sites-verify.<hostname>` TXT verification tokens and verifies ownership via DNS TXT lookup before permitting TLS certificate provisioning.
   - Prevents cross-tenant hostname hijacking and blocks TLS provisioning for unverified domains (`409 DOMAIN_NOT_VERIFIED`).

5. **Scoped `/mcp` Endpoint for `Quanti AI` (Write-Gated via Consent Sheet; Fail-Closed Publish)**:
   - OAuth 2.1 / delegated QuantID token verification (`aud === "quant-sites"`, expiry check, scope check, `org_id` derived solely from the token).
   - Read tools (`sites.pages.list`, `sites.pages.get`) require `sites.read`.
   - Write tool `sites.page.propose_draft_blocks` requires `sites.write` + a single-use, 5-minute TTL `X-Quant-Consent` grant bound to `org_id + user_id + tool + canonical_args_sha256`; modifies draft state only and **never** publishes to production.
   - Write tool `sites.page.publish` requires `sites.write` + step-up MFA (`acr: "urn:quant:mfa"`) + a human-confirmed Consent Sheet grant (`user_confirmed_publish: true`). Fails closed on missing consent, missing user confirmation, missing step-up MFA, tampered arguments, or grant replay.

## Quickstart

```bash
# Run test suite (node --test)
npm test

# Start sites-engine server (default http://127.0.0.1:4330)
npm start
```

## HTTP & MCP Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Health check + SQLite WAL mode verification |
| `POST` | `/v1/sites` | Create tenant-scoped site |
| `GET` | `/v1/sites` | List sites in caller's org |
| `POST` | `/v1/sites/:siteId/pages` | Create page with draft block tree |
| `GET` | `/v1/sites/:siteId/pages` | List pages for a site |
| `GET` | `/v1/sites/:siteId/pages/:pageId` | Get page draft + active published version |
| `PUT` | `/v1/sites/:siteId/pages/:pageId/draft` | Update draft block tree / SEO / title |
| `POST` | `/v1/sites/:siteId/pages/:pageId/publish` | Create immutable published version |
| `POST` | `/v1/sites/:siteId/pages/:pageId/rollback` | Instant rollback to an immutable version |
| `GET` | `/v1/sites/:siteId/pages/:pageId/versions` | List immutable published versions |
| `GET` | `/v1/sites/:siteId/pages/:pageId/export` | Export deterministic static `html`, `json`, or `bundle` |
| `POST` | `/v1/sites/:siteId/domains` | Register custom domain (`PENDING_DNS`) |
| `GET` | `/v1/sites/:siteId/domains` | List custom domains for site |
| `POST` | `/v1/sites/:siteId/domains/:domainId/verify` | Verify DNS TXT ownership (`PENDING_DNS -> VERIFIED`) |
| `POST` | `/v1/sites/:siteId/domains/:domainId/provision-tls` | Provision TLS certificate (`VERIFIED -> ACTIVE_TLS`) |
| `POST` | `/v1/consent/grants` | Mint single-use Consent Sheet grant (user confirmation) |
| `POST` | `/mcp` | Scoped Quanti AI MCP JSON-RPC 2.0 endpoint |

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `QUANT_SITES_PORT` | `4330` | HTTP server port |
| `QUANT_SITES_BIND` | `127.0.0.1` | Bind address |
| `QUANT_SITES_DB_PATH` | `./data/quant-sites-engine.sqlite` | SQLite WAL database path |
| `QUANT_SITES_TOKEN_SECRET` | Ephemeral dev CSPRNG secret | HMAC-SHA256 signing key for delegated QuantID tokens |
