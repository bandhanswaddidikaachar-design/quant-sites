/**
 * Deterministic Static HTML5 & Canonical JSON Exporter for QuantSites.
 *
 * Guarantees:
 *   - Identical inputs always yield byte-identical HTML, canonical JSON, and SHA-256 digest.
 *   - All untrusted rich-text blocks pass through sanitizeRichTextHtml().
 *   - All plain text & attribute values pass through escapeHtml().
 *   - Zero upstream branding (Payload / ArtCraft tokens never appear in rendered output).
 */

import { validateAndSanitizeBlocks, sanitizeSeo } from "./blocks.mjs";
import { escapeHtml, sanitizeRichTextHtml, sanitizeUrl } from "./sanitizer.mjs";
import { canonicalJson, sha256Hex } from "./util.mjs";

function renderBlock(block) {
  const idAttr = escapeHtml(block.id);
  const typeAttr = escapeHtml(block.type);
  const childrenHtml = Array.isArray(block.children)
    ? block.children.map((child) => renderBlock(child)).join("")
    : "";

  const bpClasses = [];
  if (block.responsive) {
    for (const bp of ["desktop", "tablet", "mobile"]) {
      const cfg = block.responsive[bp];
      if (!cfg) continue;
      if (cfg.hidden) bpClasses.push(`qs-hide-${bp}`);
      if (cfg.align) bpClasses.push(`qs-align-${bp}-${cfg.align}`);
      if (cfg.padding) bpClasses.push(`qs-pad-${bp}-${cfg.padding}`);
      if (cfg.columns) bpClasses.push(`qs-cols-${bp}-${cfg.columns}`);
    }
  }
  const classAttr = [`qs-block`, `qs-${typeAttr}`, ...bpClasses].join(" ");
  const props = block.props || {};

  switch (block.type) {
    case "hero": {
      const safeCtaUrl = props.ctaUrl ? sanitizeUrl(props.ctaUrl) : null;
      const parts = [];
      if (props.eyebrow) parts.push(`<p class="qs-eyebrow">${escapeHtml(props.eyebrow)}</p>`);
      if (props.headline) parts.push(`<h1>${escapeHtml(props.headline)}</h1>`);
      if (props.subheadline) parts.push(`<p class="qs-lead">${escapeHtml(props.subheadline)}</p>`);
      if (props.ctaLabel && safeCtaUrl) {
        parts.push(
          `<a class="qs-btn qs-btn-primary" href="${escapeHtml(safeCtaUrl)}">${escapeHtml(props.ctaLabel)}</a>`,
        );
      }
      if (childrenHtml) parts.push(childrenHtml);
      return `<section data-block-id="${idAttr}" data-block-type="hero" class="${classAttr}">${parts.join("")}</section>`;
    }
    case "section": {
      const anchorAttr = props.anchor ? ` id="${escapeHtml(props.anchor)}"` : "";
      const variant = escapeHtml(props.variant || "default");
      return `<section${anchorAttr} data-block-id="${idAttr}" data-block-type="section" data-variant="${variant}" class="${classAttr}">${childrenHtml}</section>`;
    }
    case "columns": {
      const count = Number.isInteger(props.count) ? props.count : 2;
      const gap = escapeHtml(props.gap || "md");
      return `<div data-block-id="${idAttr}" data-block-type="columns" data-columns="${count}" data-gap="${gap}" class="${classAttr}">${childrenHtml}</div>`;
    }
    case "feature_grid": {
      const heading = props.heading ? `<h2>${escapeHtml(props.heading)}</h2>` : "";
      const items = (props.items || [])
        .map(
          (item) =>
            `<article class="qs-feature"><h3>${escapeHtml(item.title)}</h3><p>${escapeHtml(item.description)}</p></article>`,
        )
        .join("");
      return `<section data-block-id="${idAttr}" data-block-type="feature_grid" class="${classAttr}">${heading}<div class="qs-grid">${items}${childrenHtml}</div></section>`;
    }
    case "rich_text": {
      const safeHtml = sanitizeRichTextHtml(props.html || "");
      return `<div data-block-id="${idAttr}" data-block-type="rich_text" class="${classAttr}">${safeHtml}</div>`;
    }
    case "heading": {
      const level = Number.isInteger(props.level) && props.level >= 1 && props.level <= 6 ? props.level : 2;
      return `<h${level} data-block-id="${idAttr}" data-block-type="heading" class="${classAttr}">${escapeHtml(props.text || "")}</h${level}>`;
    }
    case "paragraph":
      return `<p data-block-id="${idAttr}" data-block-type="paragraph" class="${classAttr}">${escapeHtml(props.text || "")}</p>`;
    case "image": {
      const src = props.src ? sanitizeUrl(props.src, { allowMailto: false }) : null;
      const imgTag = src
        ? `<img src="${escapeHtml(src)}" alt="${escapeHtml(props.alt || "")}" loading="lazy">`
        : "";
      const capTag = props.caption ? `<figcaption>${escapeHtml(props.caption)}</figcaption>` : "";
      return `<figure data-block-id="${idAttr}" data-block-type="image" class="${classAttr}">${imgTag}${capTag}</figure>`;
    }
    case "cta_button": {
      const href = props.href ? sanitizeUrl(props.href, { allowMailto: true }) : null;
      const variant = escapeHtml(props.variant || "primary");
      if (href) {
        return `<a data-block-id="${idAttr}" data-block-type="cta_button" class="${classAttr} qs-btn-${variant}" href="${escapeHtml(href)}">${escapeHtml(props.label || "")}</a>`;
      }
      return `<span data-block-id="${idAttr}" data-block-type="cta_button" class="${classAttr} qs-btn-${variant}">${escapeHtml(props.label || "")}</span>`;
    }
    case "quote": {
      const cite = props.citation ? `<cite>${escapeHtml(props.citation)}</cite>` : "";
      return `<blockquote data-block-id="${idAttr}" data-block-type="quote" class="${classAttr}"><p>${escapeHtml(props.text || "")}</p>${cite}</blockquote>`;
    }
    case "list": {
      const tag = props.ordered ? "ol" : "ul";
      const items = (props.items || []).map((item) => `<li>${escapeHtml(item)}</li>`).join("");
      return `<${tag} data-block-id="${idAttr}" data-block-type="list" class="${classAttr}">${items}</${tag}>`;
    }
    case "code_block": {
      const lang = props.language ? ` data-lang="${escapeHtml(props.language)}"` : "";
      return `<pre data-block-id="${idAttr}" data-block-type="code_block"${lang} class="${classAttr}"><code>${escapeHtml(props.code || "")}</code></pre>`;
    }
    case "divider":
      return `<hr data-block-id="${idAttr}" data-block-type="divider" class="${classAttr}">`;
    case "form": {
      const fieldsHtml = (props.fields || [])
        .map((f) => {
          const name = escapeHtml(f.name);
          const label = escapeHtml(f.label);
          const req = f.required ? " required" : "";
          const control =
            f.type === "textarea"
              ? `<textarea name="${name}"${req}></textarea>`
              : `<input type="${escapeHtml(f.type)}" name="${name}"${req}>`;
          return `<label><span>${label}</span>${control}</label>`;
        })
        .join("");
      return `<form data-block-id="${idAttr}" data-block-type="form" data-form-id="${escapeHtml(props.formId || idAttr)}" class="${classAttr}" method="post">${fieldsHtml}<button type="submit">${escapeHtml(props.submitLabel || "Submit")}</button></form>`;
    }
    default:
      return "";
  }
}

/**
 * Compiles a site/page snapshot into deterministic HTML5, canonical JSON, and SHA-256 digest.
 */
export function buildDeterministicExport({
  siteSlug,
  siteName,
  locale = "en-IN",
  pageSlug,
  title,
  seo = {},
  blocks = [],
}) {
  const cleanBlocks = validateAndSanitizeBlocks(blocks);
  const cleanSeo = sanitizeSeo(seo);

  const exportDocument = {
    schema: "quant.sites.export.v1",
    site: {
      slug: siteSlug,
      name: siteName,
      locale,
    },
    page: {
      slug: pageSlug,
      title,
      seo: cleanSeo,
    },
    blocks: cleanBlocks,
  };

  const canonical = canonicalJson(exportDocument);

  const metaTags = [
    `<meta charset="utf-8">`,
    `<meta name="viewport" content="width=device-width,initial-scale=1">`,
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src https: data:; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'">`,
  ];
  if (cleanSeo.description) {
    metaTags.push(`<meta name="description" content="${escapeHtml(cleanSeo.description)}">`);
  }
  if (cleanSeo.noIndex) {
    metaTags.push(`<meta name="robots" content="noindex,nofollow">`);
  }
  if (cleanSeo.canonicalUrl) {
    metaTags.push(`<link rel="canonical" href="${escapeHtml(cleanSeo.canonicalUrl)}">`);
  }
  if (cleanSeo.ogImage) {
    metaTags.push(`<meta property="og:image" content="${escapeHtml(cleanSeo.ogImage)}">`);
  }

  const bodyHtml = cleanBlocks.map((block) => renderBlock(block)).join("");
  const html =
    `<!DOCTYPE html>` +
    `<html lang="${escapeHtml(locale)}">` +
    `<head>${metaTags.join("")}<title>${escapeHtml(title)} — ${escapeHtml(siteName)}</title></head>` +
    `<body><main data-quant-site="${escapeHtml(siteSlug)}" data-quant-page="${escapeHtml(pageSlug)}">${bodyHtml}</main></body>` +
    `</html>`;

  const contentSha256 = sha256Hex(`${canonical}\n${html}`);

  return {
    blocks: cleanBlocks,
    seo: cleanSeo,
    canonicalJson: canonical,
    renderedHtml: html,
    contentSha256,
  };
}
