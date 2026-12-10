/**
 * Multi-tenant Site & Block-Tree CMS with Immutable Versioned Publishes
 * and Instant Rollback for QuantSites.
 */

import { sanitizeSeo, validateAndSanitizeBlocks } from "./blocks.mjs";
import { buildDeterministicExport } from "./exporter.mjs";
import { withTransaction } from "./store.mjs";
import {
  assertNonEmptyString,
  httpError,
  newId,
  normalizePageSlug,
  normalizeSiteSlug,
  nowIso,
} from "./util.mjs";

function formatSite(row) {
  if (!row) return null;
  return {
    id: row.id,
    org_id: row.org_id,
    slug: row.slug,
    name: row.name,
    default_locale: row.default_locale,
    theme: JSON.parse(row.theme_json),
    seo_defaults: JSON.parse(row.seo_defaults_json),
    status: row.status,
    created_by: row.created_by,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function formatVersion(row) {
  if (!row) return null;
  return {
    id: row.id,
    site_id: row.site_id,
    page_id: row.page_id,
    org_id: row.org_id,
    version_number: row.version_number,
    title: row.title,
    slug: row.slug,
    seo: JSON.parse(row.seo_json),
    blocks: JSON.parse(row.blocks_json),
    canonical_json: row.canonical_json,
    rendered_html: row.rendered_html,
    content_sha256: row.content_sha256,
    published_by: row.published_by,
    publish_note: row.publish_note,
    created_at: row.created_at,
  };
}

function formatPage(row, publishedVersionRow = null) {
  if (!row) return null;
  return {
    id: row.id,
    site_id: row.site_id,
    org_id: row.org_id,
    slug: row.slug,
    title: row.title,
    seo: JSON.parse(row.seo_json),
    draft_blocks: JSON.parse(row.draft_blocks_json),
    draft_revision: row.draft_revision,
    status: row.status,
    published_version_id: row.published_version_id,
    published_version: publishedVersionRow
      ? {
          id: publishedVersionRow.id,
          version_number: publishedVersionRow.version_number,
          content_sha256: publishedVersionRow.content_sha256,
          published_by: publishedVersionRow.published_by,
          created_at: publishedVersionRow.created_at,
        }
      : null,
    updated_by: row.updated_by,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export function createSite(db, actor, input) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  const slug = normalizeSiteSlug(input.slug);
  const name = assertNonEmptyString(input.name, "name", 160);
  const defaultLocale =
    typeof input.default_locale === "string" && /^[a-z]{2}(?:-[A-Z]{2})?$/.test(input.default_locale)
      ? input.default_locale
      : "en-IN";
  const theme =
    input.theme && typeof input.theme === "object" && !Array.isArray(input.theme)
      ? input.theme
      : {};
  const seoDefaults = sanitizeSeo(input.seo_defaults);

  const id = newId("site");
  const ts = nowIso();

  try {
    db.prepare(
      `INSERT INTO sites (
        id, org_id, slug, name, default_locale, theme_json, seo_defaults_json,
        status, created_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?)`,
    ).run(
      id,
      orgId,
      slug,
      name,
      defaultLocale,
      JSON.stringify(theme),
      JSON.stringify(seoDefaults),
      userId,
      ts,
      ts,
    );
  } catch (err) {
    if (String(err?.message || "").includes("UNIQUE")) {
      throw httpError(409, "SITE_SLUG_EXISTS", `Site slug "${slug}" already exists in org ${orgId}`);
    }
    throw err;
  }

  return getSite(db, orgId, id);
}

export function getSite(db, orgId, siteId) {
  const row = db
    .prepare("SELECT * FROM sites WHERE id = ? AND org_id = ?")
    .get(siteId, orgId);
  if (!row) {
    throw httpError(404, "SITE_NOT_FOUND", `Site ${siteId} not found`);
  }
  return formatSite(row);
}

export function listSites(db, orgId) {
  const rows = db
    .prepare("SELECT * FROM sites WHERE org_id = ? ORDER BY created_at DESC, id ASC")
    .all(orgId);
  return rows.map(formatSite);
}

export function createPage(db, actor, siteId, input) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  getSite(db, orgId, siteId);

  const slug = normalizePageSlug(input.slug);
  const title = assertNonEmptyString(input.title, "title", 240);
  const seo = sanitizeSeo(input.seo);
  const blocks = validateAndSanitizeBlocks(input.blocks ?? []);

  const id = newId("page");
  const ts = nowIso();

  try {
    db.prepare(
      `INSERT INTO pages (
        id, site_id, org_id, slug, title, seo_json, draft_blocks_json,
        draft_revision, status, published_version_id, updated_by, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'DRAFT', NULL, ?, ?, ?)`,
    ).run(
      id,
      siteId,
      orgId,
      slug,
      title,
      JSON.stringify(seo),
      JSON.stringify(blocks),
      userId,
      ts,
      ts,
    );
  } catch (err) {
    if (String(err?.message || "").includes("UNIQUE")) {
      throw httpError(409, "PAGE_SLUG_EXISTS", `Page slug "${slug}" already exists on site ${siteId}`);
    }
    throw err;
  }

  return getPage(db, orgId, siteId, id);
}

export function listPages(db, orgId, siteId = null) {
  const rows = siteId
    ? db
        .prepare("SELECT * FROM pages WHERE org_id = ? AND site_id = ? ORDER BY updated_at DESC, id ASC")
        .all(orgId, siteId)
    : db
        .prepare("SELECT * FROM pages WHERE org_id = ? ORDER BY updated_at DESC, id ASC")
        .all(orgId);

  const versionStmt = db.prepare(
    "SELECT id, version_number, content_sha256, published_by, created_at FROM publish_versions WHERE id = ? AND org_id = ?",
  );
  return rows.map((row) => {
    const pub = row.published_version_id
      ? versionStmt.get(row.published_version_id, orgId)
      : null;
    return formatPage(row, pub);
  });
}

export function getPage(db, orgId, siteId, pageId) {
  const row = db
    .prepare("SELECT * FROM pages WHERE id = ? AND site_id = ? AND org_id = ?")
    .get(pageId, siteId, orgId);
  if (!row) {
    throw httpError(404, "PAGE_NOT_FOUND", `Page ${pageId} not found`);
  }
  const pub = row.published_version_id
    ? db
        .prepare(
          "SELECT id, version_number, content_sha256, published_by, created_at FROM publish_versions WHERE id = ? AND org_id = ?",
        )
        .get(row.published_version_id, orgId)
    : null;
  return formatPage(row, pub);
}

export function updateDraft(db, actor, siteId, pageId, input) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);

  return withTransaction(db, () => {
    const existing = db
      .prepare("SELECT * FROM pages WHERE id = ? AND site_id = ? AND org_id = ?")
      .get(pageId, siteId, orgId);
    if (!existing) {
      throw httpError(404, "PAGE_NOT_FOUND", `Page ${pageId} not found`);
    }

    const nextTitle =
      input.title !== undefined ? assertNonEmptyString(input.title, "title", 240) : existing.title;
    const nextSeo =
      input.seo !== undefined ? sanitizeSeo(input.seo) : JSON.parse(existing.seo_json);
    const nextBlocks =
      input.blocks !== undefined
        ? validateAndSanitizeBlocks(input.blocks)
        : JSON.parse(existing.draft_blocks_json);

    const ts = nowIso();
    const nextRevision = existing.draft_revision + 1;

    db.prepare(
      `UPDATE pages
       SET title = ?, seo_json = ?, draft_blocks_json = ?, draft_revision = ?,
           updated_by = ?, updated_at = ?
       WHERE id = ? AND site_id = ? AND org_id = ?`,
    ).run(
      nextTitle,
      JSON.stringify(nextSeo),
      JSON.stringify(nextBlocks),
      nextRevision,
      userId,
      ts,
      pageId,
      siteId,
      orgId,
    );

    return getPage(db, orgId, siteId, pageId);
  });
}

export function publishPage(db, actor, siteId, pageId, options = {}) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  const publishNote =
    typeof options.note === "string" ? options.note.trim().slice(0, 500) : "";

  return withTransaction(db, () => {
    const site = db
      .prepare("SELECT * FROM sites WHERE id = ? AND org_id = ?")
      .get(siteId, orgId);
    if (!site) {
      throw httpError(404, "SITE_NOT_FOUND", `Site ${siteId} not found`);
    }

    const page = db
      .prepare("SELECT * FROM pages WHERE id = ? AND site_id = ? AND org_id = ?")
      .get(pageId, siteId, orgId);
    if (!page) {
      throw httpError(404, "PAGE_NOT_FOUND", `Page ${pageId} not found`);
    }

    const draftBlocks = JSON.parse(page.draft_blocks_json);
    const seo = JSON.parse(page.seo_json);

    const compiled = buildDeterministicExport({
      siteSlug: site.slug,
      siteName: site.name,
      locale: site.default_locale,
      pageSlug: page.slug,
      title: page.title,
      seo,
      blocks: draftBlocks,
    });

    const maxRow = db
      .prepare("SELECT COALESCE(MAX(version_number), 0) AS max_ver FROM publish_versions WHERE page_id = ? AND org_id = ?")
      .get(pageId, orgId);
    const nextVersionNumber = Number(maxRow.max_ver) + 1;
    const versionId = newId("ver");
    const eventId = newId("pevt");
    const ts = nowIso();

    db.prepare(
      `INSERT INTO publish_versions (
        id, site_id, page_id, org_id, version_number, title, slug,
        seo_json, blocks_json, canonical_json, rendered_html, content_sha256,
        published_by, publish_note, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      versionId,
      siteId,
      pageId,
      orgId,
      nextVersionNumber,
      page.title,
      page.slug,
      JSON.stringify(compiled.seo),
      JSON.stringify(compiled.blocks),
      compiled.canonicalJson,
      compiled.renderedHtml,
      compiled.contentSha256,
      userId,
      publishNote,
      ts,
    );

    db.prepare(
      `INSERT INTO publish_events (
        id, org_id, site_id, page_id, action, from_version_id, to_version_id,
        actor_id, reason, created_at
      ) VALUES (?, ?, ?, ?, 'PUBLISH', ?, ?, ?, ?, ?)`,
    ).run(
      eventId,
      orgId,
      siteId,
      pageId,
      page.published_version_id ?? null,
      versionId,
      userId,
      publishNote || `Publish v${nextVersionNumber}`,
      ts,
    );

    db.prepare(
      `UPDATE pages
       SET status = 'PUBLISHED', published_version_id = ?, updated_by = ?, updated_at = ?
       WHERE id = ? AND site_id = ? AND org_id = ?`,
    ).run(versionId, userId, ts, pageId, siteId, orgId);

    const created = db
      .prepare("SELECT * FROM publish_versions WHERE id = ? AND org_id = ?")
      .get(versionId, orgId);

    return {
      page: getPage(db, orgId, siteId, pageId),
      version: formatVersion(created),
    };
  });
}

export function rollbackPage(db, actor, siteId, pageId, input = {}) {
  const orgId = assertNonEmptyString(actor.org_id, "org_id", 128);
  const userId = assertNonEmptyString(actor.user_id, "user_id", 128);
  const reason = typeof input.reason === "string" ? input.reason.trim().slice(0, 500) : "Instant rollback";
  const restoreDraft = Boolean(input.restore_draft);

  return withTransaction(db, () => {
    const page = db
      .prepare("SELECT * FROM pages WHERE id = ? AND site_id = ? AND org_id = ?")
      .get(pageId, siteId, orgId);
    if (!page) {
      throw httpError(404, "PAGE_NOT_FOUND", `Page ${pageId} not found`);
    }

    let target = null;
    if (typeof input.target_version_id === "string" && input.target_version_id.trim()) {
      target = db
        .prepare(
          "SELECT * FROM publish_versions WHERE id = ? AND page_id = ? AND site_id = ? AND org_id = ?",
        )
        .get(input.target_version_id.trim(), pageId, siteId, orgId);
    } else if (Number.isInteger(input.target_version_number) && input.target_version_number >= 1) {
      target = db
        .prepare(
          "SELECT * FROM publish_versions WHERE version_number = ? AND page_id = ? AND site_id = ? AND org_id = ?",
        )
        .get(input.target_version_number, pageId, siteId, orgId);
    } else {
      throw httpError(
        400,
        "INVALID_ROLLBACK_TARGET",
        "Provide target_version_id or integer target_version_number",
      );
    }

    if (!target) {
      throw httpError(404, "VERSION_NOT_FOUND", "Target immutable publish version not found");
    }

    const ts = nowIso();
    const eventId = newId("pevt");

    db.prepare(
      `INSERT INTO publish_events (
        id, org_id, site_id, page_id, action, from_version_id, to_version_id,
        actor_id, reason, created_at
      ) VALUES (?, ?, ?, ?, 'ROLLBACK', ?, ?, ?, ?, ?)`,
    ).run(
      eventId,
      orgId,
      siteId,
      pageId,
      page.published_version_id ?? null,
      target.id,
      userId,
      reason,
      ts,
    );

    if (restoreDraft) {
      db.prepare(
        `UPDATE pages
         SET status = 'PUBLISHED', published_version_id = ?,
             title = ?, seo_json = ?, draft_blocks_json = ?,
             draft_revision = draft_revision + 1, updated_by = ?, updated_at = ?
         WHERE id = ? AND site_id = ? AND org_id = ?`,
      ).run(
        target.id,
        target.title,
        target.seo_json,
        target.blocks_json,
        userId,
        ts,
        pageId,
        siteId,
        orgId,
      );
    } else {
      db.prepare(
        `UPDATE pages
         SET status = 'PUBLISHED', published_version_id = ?, updated_by = ?, updated_at = ?
         WHERE id = ? AND site_id = ? AND org_id = ?`,
      ).run(target.id, userId, ts, pageId, siteId, orgId);
    }

    return {
      page: getPage(db, orgId, siteId, pageId),
      active_version: formatVersion(target),
      rollback_event_id: eventId,
    };
  });
}

export function listPageVersions(db, orgId, siteId, pageId) {
  getPage(db, orgId, siteId, pageId);
  const rows = db
    .prepare(
      `SELECT * FROM publish_versions
       WHERE org_id = ? AND site_id = ? AND page_id = ?
       ORDER BY version_number DESC`,
    )
    .all(orgId, siteId, pageId);
  return rows.map(formatVersion);
}

export function listPublishEvents(db, orgId, siteId, pageId) {
  getPage(db, orgId, siteId, pageId);
  return db
    .prepare(
      `SELECT id, org_id, site_id, page_id, action, from_version_id, to_version_id, actor_id, reason, created_at
       FROM publish_events
       WHERE org_id = ? AND site_id = ? AND page_id = ?
       ORDER BY seq ASC`,
    )
    .all(orgId, siteId, pageId);
}

export function exportPublishedPage(db, orgId, siteId, pageId, options = {}) {
  const page = db
    .prepare("SELECT * FROM pages WHERE id = ? AND site_id = ? AND org_id = ?")
    .get(pageId, siteId, orgId);
  if (!page) {
    throw httpError(404, "PAGE_NOT_FOUND", `Page ${pageId} not found`);
  }

  let versionRow = null;
  if (options.versionNumber !== undefined && options.versionNumber !== null) {
    const verNum = Number(options.versionNumber);
    if (!Number.isInteger(verNum) || verNum < 1) {
      throw httpError(400, "INVALID_VERSION", "version must be a positive integer");
    }
    versionRow = db
      .prepare(
        "SELECT * FROM publish_versions WHERE org_id = ? AND site_id = ? AND page_id = ? AND version_number = ?",
      )
      .get(orgId, siteId, pageId, verNum);
  } else {
    if (!page.published_version_id) {
      throw httpError(404, "PAGE_NOT_PUBLISHED", `Page ${pageId} has no active published version`);
    }
    versionRow = db
      .prepare("SELECT * FROM publish_versions WHERE id = ? AND org_id = ?")
      .get(page.published_version_id, orgId);
  }

  if (!versionRow) {
    throw httpError(404, "VERSION_NOT_FOUND", "Requested published version not found");
  }

  return formatVersion(versionRow);
}
