/**
 * SQLite WAL persistent store (node:sqlite) for QuantSites Engine.
 *
 * Enforces:
 *   - PRAGMA journal_mode = WAL
 *   - PRAGMA synchronous = FULL
 *   - PRAGMA foreign_keys = ON
 *   - Append-only immutability triggers on publish_versions, publish_events,
 *     domain_events, and mcp_audit_log.
 */

import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS sites (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL,
  slug              TEXT NOT NULL,
  name              TEXT NOT NULL,
  default_locale    TEXT NOT NULL DEFAULT 'en-IN',
  theme_json        TEXT NOT NULL DEFAULT '{}',
  seo_defaults_json TEXT NOT NULL DEFAULT '{}',
  status            TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
  created_by        TEXT NOT NULL,
  created_at        TEXT NOT NULL,
  updated_at        TEXT NOT NULL,
  UNIQUE (org_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_sites_org_status
  ON sites (org_id, status);

CREATE TABLE IF NOT EXISTS pages (
  id                   TEXT PRIMARY KEY,
  site_id              TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  org_id               TEXT NOT NULL,
  slug                 TEXT NOT NULL,
  title                TEXT NOT NULL,
  seo_json             TEXT NOT NULL DEFAULT '{}',
  draft_blocks_json    TEXT NOT NULL DEFAULT '[]',
  draft_revision       INTEGER NOT NULL DEFAULT 1 CHECK (draft_revision >= 1),
  status               TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PUBLISHED', 'UNPUBLISHED')),
  published_version_id TEXT,
  updated_by           TEXT NOT NULL,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL,
  UNIQUE (site_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_pages_org_site
  ON pages (org_id, site_id, status);

CREATE TABLE IF NOT EXISTS publish_versions (
  seq            INTEGER PRIMARY KEY AUTOINCREMENT,
  id             TEXT NOT NULL UNIQUE,
  site_id        TEXT NOT NULL REFERENCES sites(id),
  page_id        TEXT NOT NULL REFERENCES pages(id),
  org_id         TEXT NOT NULL,
  version_number INTEGER NOT NULL CHECK (version_number >= 1),
  title          TEXT NOT NULL,
  slug           TEXT NOT NULL,
  seo_json       TEXT NOT NULL,
  blocks_json    TEXT NOT NULL,
  canonical_json TEXT NOT NULL,
  rendered_html  TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  published_by   TEXT NOT NULL,
  publish_note   TEXT NOT NULL DEFAULT '',
  created_at     TEXT NOT NULL,
  UNIQUE (page_id, version_number)
);

CREATE INDEX IF NOT EXISTS idx_publish_versions_page
  ON publish_versions (org_id, page_id, version_number DESC);

CREATE TABLE IF NOT EXISTS publish_events (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  id              TEXT NOT NULL UNIQUE,
  org_id          TEXT NOT NULL,
  site_id         TEXT NOT NULL REFERENCES sites(id),
  page_id         TEXT NOT NULL REFERENCES pages(id),
  action          TEXT NOT NULL CHECK (action IN ('PUBLISH', 'ROLLBACK', 'UNPUBLISH')),
  from_version_id TEXT,
  to_version_id   TEXT REFERENCES publish_versions(id),
  actor_id        TEXT NOT NULL,
  reason          TEXT NOT NULL DEFAULT '',
  created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_publish_events_page
  ON publish_events (org_id, page_id, seq DESC);

CREATE TABLE IF NOT EXISTS custom_domains (
  id                       TEXT PRIMARY KEY,
  site_id                  TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  org_id                   TEXT NOT NULL,
  hostname                 TEXT NOT NULL UNIQUE,
  status                   TEXT NOT NULL CHECK (status IN ('PENDING_DNS', 'VERIFIED', 'ACTIVE_TLS')),
  verification_record_name TEXT NOT NULL,
  verification_token       TEXT NOT NULL,
  cname_target             TEXT NOT NULL DEFAULT 'sites-edge.quantrinity.in',
  verified_at              TEXT,
  tls_cert_serial          TEXT,
  tls_cert_fingerprint     TEXT,
  tls_issuer               TEXT,
  tls_provisioned_at       TEXT,
  tls_expires_at           TEXT,
  last_checked_at          TEXT,
  last_check_error         TEXT,
  created_by               TEXT NOT NULL,
  created_at               TEXT NOT NULL,
  updated_at               TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_custom_domains_org_site
  ON custom_domains (org_id, site_id, status);

CREATE TABLE IF NOT EXISTS domain_events (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  id          TEXT NOT NULL UNIQUE,
  domain_id   TEXT NOT NULL REFERENCES custom_domains(id),
  org_id      TEXT NOT NULL,
  from_status TEXT NOT NULL,
  to_status   TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',
  actor_id    TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consent_grants (
  id                     TEXT PRIMARY KEY,
  org_id                 TEXT NOT NULL,
  user_id                TEXT NOT NULL,
  tool                   TEXT NOT NULL,
  token_sha256           TEXT NOT NULL UNIQUE,
  args_sha256            TEXT NOT NULL,
  diff_summary           TEXT NOT NULL,
  user_confirmed_publish INTEGER NOT NULL DEFAULT 0 CHECK (user_confirmed_publish IN (0, 1)),
  step_up_verified       INTEGER NOT NULL DEFAULT 0 CHECK (step_up_verified IN (0, 1)),
  expires_at             TEXT NOT NULL,
  consumed_at            TEXT,
  created_at             TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_consent_grants_lookup
  ON consent_grants (org_id, user_id, tool, expires_at);

CREATE TABLE IF NOT EXISTS mcp_audit_log (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  id          TEXT NOT NULL UNIQUE,
  trace_id    TEXT NOT NULL,
  org_id      TEXT NOT NULL,
  user_id     TEXT NOT NULL,
  tool        TEXT NOT NULL,
  args_sha256 TEXT NOT NULL,
  consent_id  TEXT,
  status      TEXT NOT NULL CHECK (status IN ('ALLOWED', 'DENIED', 'ERROR')),
  error_code  TEXT NOT NULL DEFAULT '',
  latency_ms  INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
  created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mcp_audit_org
  ON mcp_audit_log (org_id, seq DESC);

-- Immutability triggers on append-only tables
CREATE TRIGGER IF NOT EXISTS trg_publish_versions_no_update
  BEFORE UPDATE ON publish_versions
  BEGIN
    SELECT RAISE(ABORT, 'publish_versions is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_publish_versions_no_delete
  BEFORE DELETE ON publish_versions
  BEGIN
    SELECT RAISE(ABORT, 'publish_versions is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_publish_events_no_update
  BEFORE UPDATE ON publish_events
  BEGIN
    SELECT RAISE(ABORT, 'publish_events is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_publish_events_no_delete
  BEFORE DELETE ON publish_events
  BEGIN
    SELECT RAISE(ABORT, 'publish_events is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_domain_events_no_update
  BEFORE UPDATE ON domain_events
  BEGIN
    SELECT RAISE(ABORT, 'domain_events is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_domain_events_no_delete
  BEFORE DELETE ON domain_events
  BEGIN
    SELECT RAISE(ABORT, 'domain_events is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_mcp_audit_no_update
  BEFORE UPDATE ON mcp_audit_log
  BEGIN
    SELECT RAISE(ABORT, 'mcp_audit_log is immutable');
  END;

CREATE TRIGGER IF NOT EXISTS trg_mcp_audit_no_delete
  BEFORE DELETE ON mcp_audit_log
  BEGIN
    SELECT RAISE(ABORT, 'mcp_audit_log is immutable');
  END;
`;

export function openStore(dbPath) {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA busy_timeout = 5000;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA synchronous = FULL;");
  db.exec(SCHEMA);
  return db;
}

export function withTransaction(db, fn) {
  db.exec("BEGIN IMMEDIATE;");
  try {
    const result = fn();
    db.exec("COMMIT;");
    return result;
  } catch (err) {
    try {
      db.exec("ROLLBACK;");
    } catch {
      // Ignore rollback errors if transaction already aborted
    }
    throw err;
  }
}
