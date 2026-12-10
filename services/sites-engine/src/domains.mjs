/**
 * Custom Domain DNS/TXT Ownership Verification & TLS Provisioning State Machine
 *
 * State transitions (strictly fail-closed):
 *   PENDING_DNS  --(DNS TXT match)-->  VERIFIED  --(ACME/TLS issuer)-->  ACTIVE_TLS
 */

import { timingSafeEqual } from "node:crypto";
import { resolveTxt as defaultResolveTxt } from "node:dns/promises";

import { getSite } from "./cms.mjs";
import { withTransaction } from "./store.mjs";
import { assertNonEmptyString, httpError, newId, nowIso, randomHex, sha256Hex } from "./util.mjs";

const CNAME_TARGET = "sites-edge.quantrinity.in";
const RESERVED_SUFFIXES = [".localhost", ".local", ".internal", ".arpa", ".quantrinity.in"];
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

export function normalizeHostname(rawHostname) {
  const input = assertNonEmptyString(rawHostname, "hostname", 253).toLowerCase().replace(/\.$/, "");
  if (input.length < 4 || input.length > 253) {
    throw httpError(400, "INVALID_HOSTNAME", "Hostname must be between 4 and 253 characters");
  }
  if (IPV4_RE.test(input) || input.includes(":") || input === "localhost") {
    throw httpError(400, "INVALID_HOSTNAME", "IP literals and localhost are not valid custom domains");
  }
  for (const suffix of RESERVED_SUFFIXES) {
    if (input.endsWith(suffix) || input === suffix.slice(1)) {
      throw httpError(400, "RESERVED_HOSTNAME", `Hostname "${input}" uses a reserved domain suffix`);
    }
  }
  const labels = input.split(".");
  if (labels.length < 2) {
    throw httpError(400, "INVALID_HOSTNAME", "Hostname must include at least one dot");
  }
  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      throw httpError(400, "INVALID_HOSTNAME", `Invalid DNS label "${label}" in hostname`);
    }
  }
  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld) || tld.length < 2) {
    throw httpError(400, "INVALID_HOSTNAME", "Hostname TLD must be at least 2 alphabetic characters");
  }
  return input;
}

function formatDomain(row) {
  if (!row) return null;
  return {
    id: row.id,
    site_id: row.site_id,
    org_id: row.org_id,
    hostname: row.hostname,
    status: row.status,
    dns_instructions: {
      txt_name: row.verification_record_name,
      txt_value: row.verification_token,
      cname_name: row.hostname,
      cname_target: row.cname_target,
    },
    verified_at: row.verified_at,
    tls: row.tls_cert_serial
      ? {
          serial: row.tls_cert_serial,
          fingerprint_sha256: row.tls_cert_fingerprint,
          issuer: row.tls_issuer,
          provisioned_at: row.tls_provisioned_at,
          expires_at: row.tls_expires_at,
        }
      : null,
    last_checked_at: row.last_checked_at,
    last_check_error: row.last_check_error,
    created_by: row.created_by,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function safeTokenMatch(candidate, expected) {
  const a = Buffer.from(String(candidate), "utf8");
  const b = Buffer.from(String(expected), "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function defaultTlsIssuer({ hostname, domainId, now }) {
  const issuedAt = new Date(now);
  const expiresAt = new Date(now + 90 * 24 * 60 * 60 * 1000);
  const serial = randomHex(16);
  const fingerprintSha256 = sha256Hex(`acme-tls:${domainId}:${hostname}:${serial}:${issuedAt.toISOString()}`);
  return {
    serial,
    fingerprint_sha256: fingerprintSha256,
    issuer: "QuantSites ACME CA (Let's Encrypt Compatible)",
    provisioned_at: issuedAt.toISOString(),
    expires_at: expiresAt.toISOString(),
  };
}

export function registerCustomDomain(db, actor, siteId, input) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  getSite(db, orgId, siteId);

  const hostname = normalizeHostname(input.hostname);
  const id = newId("dom");
  const verificationRecordName = `_quant-sites-verify.${hostname}`;
  const verificationToken = `qs-verify=${randomHex(16)}`;
  const ts = nowIso();

  return withTransaction(db, () => {
    const conflict = db
      .prepare("SELECT id, org_id, site_id FROM custom_domains WHERE hostname = ?")
      .get(hostname);
    if (conflict) {
      throw httpError(
        409,
        "DOMAIN_ALREADY_REGISTERED",
        `Hostname "${hostname}" is already registered`,
      );
    }

    db.prepare(
      `INSERT INTO custom_domains (
        id, site_id, org_id, hostname, status,
        verification_record_name, verification_token, cname_target,
        created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, 'PENDING_DNS', ?, ?, ?, ?, ?, ?)`,
    ).run(
      id,
      siteId,
      orgId,
      hostname,
      verificationRecordName,
      verificationToken,
      CNAME_TARGET,
      userId,
      ts,
      ts,
    );

    db.prepare(
      `INSERT INTO domain_events (id, domain_id, org_id, from_status, to_status, detail_json, actor_id, created_at)
       VALUES (?, ?, ?, 'NEW', 'PENDING_DNS', ?, ?, ?)`,
    ).run(
      newId("devt"),
      id,
      orgId,
      JSON.stringify({ hostname, verification_record_name: verificationRecordName }),
      userId,
      ts,
    );

    const row = db
      .prepare("SELECT * FROM custom_domains WHERE id = ? AND org_id = ?")
      .get(id, orgId);
    return formatDomain(row);
  });
}

export function listCustomDomains(db, orgId, siteId) {
  getSite(db, orgId, siteId);
  const rows = db
    .prepare(
      "SELECT * FROM custom_domains WHERE org_id = ? AND site_id = ? ORDER BY created_at DESC, id ASC",
    )
    .all(orgId, siteId);
  return rows.map(formatDomain);
}

export function getCustomDomain(db, orgId, siteId, domainId) {
  const row = db
    .prepare("SELECT * FROM custom_domains WHERE id = ? AND site_id = ? AND org_id = ?")
    .get(domainId, siteId, orgId);
  if (!row) {
    throw httpError(404, "DOMAIN_NOT_FOUND", `Custom domain ${domainId} not found`);
  }
  return formatDomain(row);
}

/**
 * Verifies DNS TXT ownership for a custom domain (PENDING_DNS -> VERIFIED).
 * Fails closed if the expected TXT record is absent or does not match.
 */
export async function verifyCustomDomainDns(db, actor, siteId, domainId, options = {}) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  const resolveTxt = options.resolveTxt ?? defaultResolveTxt;

  const row = db
    .prepare("SELECT * FROM custom_domains WHERE id = ? AND site_id = ? AND org_id = ?")
    .get(domainId, siteId, orgId);
  if (!row) {
    throw httpError(404, "DOMAIN_NOT_FOUND", `Custom domain ${domainId} not found`);
  }
  if (row.status === "VERIFIED" || row.status === "ACTIVE_TLS") {
    return { verified: true, domain: formatDomain(row) };
  }

  const ts = nowIso();
  let txtRecords = [];
  let lookupError = null;
  try {
    const raw = await resolveTxt(row.verification_record_name);
    txtRecords = Array.isArray(raw)
      ? raw.map((entry) => (Array.isArray(entry) ? entry.join("") : String(entry)).trim())
      : [];
  } catch (err) {
    lookupError = err?.code || err?.message || "DNS_LOOKUP_FAILED";
  }

  const matched =
    !lookupError && txtRecords.some((rec) => safeTokenMatch(rec, row.verification_token));

  if (!matched) {
    const errMsg = lookupError
      ? `DNS TXT lookup failed for ${row.verification_record_name}: ${lookupError}`
      : `Expected TXT record value not found at ${row.verification_record_name}`;
    db.prepare(
      `UPDATE custom_domains
       SET last_checked_at = ?, last_check_error = ?, updated_at = ?
       WHERE id = ? AND org_id = ?`,
    ).run(ts, errMsg, ts, domainId, orgId);

    throw httpError(422, "DNS_TXT_VERIFICATION_FAILED", errMsg, {
      record_name: row.verification_record_name,
      status: row.status,
    });
  }

  return withTransaction(db, () => {
    const fresh = db
      .prepare("SELECT * FROM custom_domains WHERE id = ? AND site_id = ? AND org_id = ?")
      .get(domainId, siteId, orgId);
    if (!fresh) {
      throw httpError(404, "DOMAIN_NOT_FOUND", `Custom domain ${domainId} not found`);
    }
    if (fresh.status === "PENDING_DNS") {
      db.prepare(
        `UPDATE custom_domains
         SET status = 'VERIFIED', verified_at = ?, last_checked_at = ?,
             last_check_error = NULL, updated_at = ?
         WHERE id = ? AND org_id = ?`,
      ).run(ts, ts, ts, domainId, orgId);

      db.prepare(
        `INSERT INTO domain_events (id, domain_id, org_id, from_status, to_status, detail_json, actor_id, created_at)
         VALUES (?, ?, ?, 'PENDING_DNS', 'VERIFIED', ?, ?, ?)`,
      ).run(
        newId("devt"),
        domainId,
        orgId,
        JSON.stringify({ record_name: fresh.verification_record_name, verified_at: ts }),
        userId,
        ts,
      );
    }

    const updated = db
      .prepare("SELECT * FROM custom_domains WHERE id = ? AND org_id = ?")
      .get(domainId, orgId);
    return { verified: true, domain: formatDomain(updated) };
  });
}

/**
 * Provisions TLS certificate for a verified custom domain (VERIFIED -> ACTIVE_TLS).
 * Strictly fails closed (409 DOMAIN_NOT_VERIFIED) if DNS ownership has not been verified.
 */
export async function provisionCustomDomainTls(db, actor, siteId, domainId, options = {}) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  const issueTlsCert = options.issueTlsCert ?? defaultTlsIssuer;

  const row = db
    .prepare("SELECT * FROM custom_domains WHERE id = ? AND site_id = ? AND org_id = ?")
    .get(domainId, siteId, orgId);
  if (!row) {
    throw httpError(404, "DOMAIN_NOT_FOUND", `Custom domain ${domainId} not found`);
  }
  if (row.status === "PENDING_DNS") {
    throw httpError(
      409,
      "DOMAIN_NOT_VERIFIED",
      `Cannot provision TLS for "${row.hostname}" while status is PENDING_DNS; verify DNS TXT ownership first`,
    );
  }
  if (row.status === "ACTIVE_TLS") {
    return { provisioned: true, domain: formatDomain(row) };
  }

  const now = options.now ?? Date.now();
  const cert = await issueTlsCert({ hostname: row.hostname, domainId: row.id, now });
  const ts = nowIso(now);

  return withTransaction(db, () => {
    const fresh = db
      .prepare("SELECT * FROM custom_domains WHERE id = ? AND site_id = ? AND org_id = ?")
      .get(domainId, siteId, orgId);
    if (!fresh) {
      throw httpError(404, "DOMAIN_NOT_FOUND", `Custom domain ${domainId} not found`);
    }
    if (fresh.status !== "VERIFIED") {
      throw httpError(
        409,
        "INVALID_DOMAIN_TRANSITION",
        `Expected status VERIFIED before TLS provisioning, got ${fresh.status}`,
      );
    }

    db.prepare(
      `UPDATE custom_domains
       SET status = 'ACTIVE_TLS',
           tls_cert_serial = ?,
           tls_cert_fingerprint = ?,
           tls_issuer = ?,
           tls_provisioned_at = ?,
           tls_expires_at = ?,
           updated_at = ?
       WHERE id = ? AND org_id = ?`,
    ).run(
      cert.serial,
      cert.fingerprint_sha256,
      cert.issuer,
      cert.provisioned_at,
      cert.expires_at,
      ts,
      domainId,
      orgId,
    );

    db.prepare(
      `INSERT INTO domain_events (id, domain_id, org_id, from_status, to_status, detail_json, actor_id, created_at)
       VALUES (?, ?, ?, 'VERIFIED', 'ACTIVE_TLS', ?, ?, ?)`,
    ).run(
      newId("devt"),
      domainId,
      orgId,
      JSON.stringify({
        serial: cert.serial,
        issuer: cert.issuer,
        expires_at: cert.expires_at,
      }),
      userId,
      ts,
    );

    const updated = db
      .prepare("SELECT * FROM custom_domains WHERE id = ? AND org_id = ?")
      .get(domainId, orgId);
    return { provisioned: true, domain: formatDomain(updated) };
  });
}
