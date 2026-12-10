-- QuantSites PostgreSQL Schema (db/001_sites_schema.sql)
-- Standalone isolated schema `quant_sites` (ADR-031, zero cross-schema FKs).
-- Multi-tenant RLS scoped via `app.current_org` (ADR-025) and immutable publish snapshots.
-- Mirrors the runtime SQLite WAL contract in services/sites-engine/src/store.mjs.

CREATE SCHEMA IF NOT EXISTS quant_sites;

-- 1. Multi-tenant Sites
CREATE TABLE IF NOT EXISTS quant_sites.sites (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL,
  slug              TEXT NOT NULL,
  name              TEXT NOT NULL,
  default_locale    TEXT NOT NULL DEFAULT 'en-IN',
  theme_json        JSONB NOT NULL DEFAULT '{}'::jsonb,
  seo_defaults_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  status            TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'ARCHIVED')),
  created_by        TEXT NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_sites_org
  ON quant_sites.sites (org_id, status);

-- 2. Pages & Editable Draft Block Trees
CREATE TABLE IF NOT EXISTS quant_sites.pages (
  id                   TEXT PRIMARY KEY,
  site_id              TEXT NOT NULL REFERENCES quant_sites.sites(id) ON DELETE CASCADE,
  org_id               TEXT NOT NULL,
  slug                 TEXT NOT NULL,
  title                TEXT NOT NULL,
  seo_json             JSONB NOT NULL DEFAULT '{}'::jsonb,
  draft_blocks_json    JSONB NOT NULL DEFAULT '[]'::jsonb,
  draft_revision       INTEGER NOT NULL DEFAULT 1 CHECK (draft_revision >= 1),
  status               TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'PUBLISHED', 'UNPUBLISHED')),
  published_version_id TEXT,
  updated_by           TEXT NOT NULL,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (site_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_pages_org_site
  ON quant_sites.pages (org_id, site_id, status);

-- 3. Immutable Versioned Publish Snapshots (append-only)
CREATE TABLE IF NOT EXISTS quant_sites.publish_versions (
  seq                  BIGSERIAL PRIMARY KEY,
  id                   TEXT NOT NULL UNIQUE,
  site_id              TEXT NOT NULL REFERENCES quant_sites.sites(id),
  page_id              TEXT NOT NULL REFERENCES quant_sites.pages(id),
  org_id               TEXT NOT NULL,
  version_number       INTEGER NOT NULL CHECK (version_number >= 1),
  title                TEXT NOT NULL,
  slug                 TEXT NOT NULL,
  seo_json             JSONB NOT NULL,
  blocks_json          JSONB NOT NULL,
  canonical_json       TEXT NOT NULL,
  rendered_html        TEXT NOT NULL,
  content_sha256       TEXT NOT NULL,
  published_by         TEXT NOT NULL,
  publish_note         TEXT NOT NULL DEFAULT '',
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (page_id, version_number)
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_versions_page
  ON quant_sites.publish_versions (org_id, page_id, version_number DESC);

-- 4. Append-Only Publish & Rollback Pointer Events
CREATE TABLE IF NOT EXISTS quant_sites.publish_events (
  seq                 BIGSERIAL PRIMARY KEY,
  id                  TEXT NOT NULL UNIQUE,
  org_id              TEXT NOT NULL,
  site_id             TEXT NOT NULL REFERENCES quant_sites.sites(id),
  page_id             TEXT NOT NULL REFERENCES quant_sites.pages(id),
  action              TEXT NOT NULL CHECK (action IN ('PUBLISH', 'ROLLBACK', 'UNPUBLISH')),
  from_version_id     TEXT,
  to_version_id       TEXT REFERENCES quant_sites.publish_versions(id),
  actor_id            TEXT NOT NULL,
  reason              TEXT NOT NULL DEFAULT '',
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_publish_events_page
  ON quant_sites.publish_events (org_id, page_id, seq DESC);

-- 5. Custom Domains & DNS/TXT -> TLS Provisioning State Machine
CREATE TABLE IF NOT EXISTS quant_sites.custom_domains (
  id                       TEXT PRIMARY KEY,
  site_id                  TEXT NOT NULL REFERENCES quant_sites.sites(id) ON DELETE CASCADE,
  org_id                   TEXT NOT NULL,
  hostname                 TEXT NOT NULL UNIQUE,
  status                   TEXT NOT NULL CHECK (status IN ('PENDING_DNS', 'VERIFIED', 'ACTIVE_TLS')),
  verification_record_name TEXT NOT NULL,
  verification_token       TEXT NOT NULL,
  cname_target             TEXT NOT NULL DEFAULT 'sites-edge.quantrinity.in',
  verified_at              TIMESTAMPTZ,
  tls_cert_serial          TEXT,
  tls_cert_fingerprint     TEXT,
  tls_issuer               TEXT,
  tls_provisioned_at       TIMESTAMPTZ,
  tls_expires_at           TIMESTAMPTZ,
  last_checked_at          TIMESTAMPTZ,
  last_check_error         TEXT,
  created_by               TEXT NOT NULL,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_domains_org_site
  ON quant_sites.custom_domains (org_id, site_id, status);

-- 6. Append-Only Domain State Transition Ledger
CREATE TABLE IF NOT EXISTS quant_sites.domain_events (
  seq          BIGSERIAL PRIMARY KEY,
  id           TEXT NOT NULL UNIQUE,
  domain_id    TEXT NOT NULL REFERENCES quant_sites.custom_domains(id),
  org_id       TEXT NOT NULL,
  from_status  TEXT NOT NULL,
  to_status    TEXT NOT NULL,
  detail_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
  actor_id     TEXT NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 7. Consent Sheet Single-Use Grants (Quanti AI MCP write gates)
CREATE TABLE IF NOT EXISTS quant_sites.consent_grants (
  id                     TEXT PRIMARY KEY,
  org_id                 TEXT NOT NULL,
  user_id                TEXT NOT NULL,
  tool                   TEXT NOT NULL,
  token_sha256           TEXT NOT NULL UNIQUE,
  args_sha256            TEXT NOT NULL,
  diff_summary           TEXT NOT NULL,
  user_confirmed_publish BOOLEAN NOT NULL DEFAULT FALSE,
  step_up_verified       BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at             TIMESTAMPTZ NOT NULL,
  consumed_at            TIMESTAMPTZ,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_consent_lookup
  ON quant_sites.consent_grants (org_id, user_id, tool, expires_at);

-- 8. Append-Only MCP Audit Log
CREATE TABLE IF NOT EXISTS quant_sites.mcp_audit_log (
  seq         BIGSERIAL PRIMARY KEY,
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
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_quant_sites_mcp_audit_org
  ON quant_sites.mcp_audit_log (org_id, seq DESC);

-- Immutability guards for append-only tables
CREATE OR REPLACE FUNCTION quant_sites.prevent_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Table %.% is immutable (append-only)', TG_TABLE_SCHEMA, TG_TABLE_NAME;
END;
$$;

DROP TRIGGER IF EXISTS trg_publish_versions_immutable ON quant_sites.publish_versions;
CREATE TRIGGER trg_publish_versions_immutable
  BEFORE UPDATE OR DELETE ON quant_sites.publish_versions
  FOR EACH ROW EXECUTE FUNCTION quant_sites.prevent_mutation();

DROP TRIGGER IF EXISTS trg_publish_events_immutable ON quant_sites.publish_events;
CREATE TRIGGER trg_publish_events_immutable
  BEFORE UPDATE OR DELETE ON quant_sites.publish_events
  FOR EACH ROW EXECUTE FUNCTION quant_sites.prevent_mutation();

DROP TRIGGER IF EXISTS trg_domain_events_immutable ON quant_sites.domain_events;
CREATE TRIGGER trg_domain_events_immutable
  BEFORE UPDATE OR DELETE ON quant_sites.domain_events
  FOR EACH ROW EXECUTE FUNCTION quant_sites.prevent_mutation();

DROP TRIGGER IF EXISTS trg_mcp_audit_immutable ON quant_sites.mcp_audit_log;
CREATE TRIGGER trg_mcp_audit_immutable
  BEFORE UPDATE OR DELETE ON quant_sites.mcp_audit_log
  FOR EACH ROW EXECUTE FUNCTION quant_sites.prevent_mutation();

-- Fail-closed multi-tenant Row-Level Security (ADR-025)
ALTER TABLE quant_sites.sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.pages ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.publish_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.publish_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.custom_domains ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.domain_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.consent_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE quant_sites.mcp_audit_log ENABLE ROW LEVEL SECURITY;

CREATE POLICY quant_sites_sites_org_isolation ON quant_sites.sites
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_pages_org_isolation ON quant_sites.pages
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_versions_org_isolation ON quant_sites.publish_versions
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_publish_events_org_isolation ON quant_sites.publish_events
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_domains_org_isolation ON quant_sites.custom_domains
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_domain_events_org_isolation ON quant_sites.domain_events
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_consent_org_isolation ON quant_sites.consent_grants
  USING (org_id = current_setting('app.current_org', true));

CREATE POLICY quant_sites_mcp_audit_org_isolation ON quant_sites.mcp_audit_log
  USING (org_id = current_setting('app.current_org', true));
