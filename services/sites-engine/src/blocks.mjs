/**
 * Typed Block-Tree Schema Validator & Sanitizer for QuantSites.
 *
 * Aligns with Payload CMS block collections + Craft-Anything responsive layout
 * overrides (desktop / tablet / mobile) while enforcing strict fail-closed
 * type, depth, count, URL, and rich-text XSS validation.
 */

import { sanitizeRichTextHtml, sanitizeUrl } from "./sanitizer.mjs";
import { httpError } from "./util.mjs";

export const ALLOWED_BLOCK_TYPES = new Set([
  "hero",
  "section",
  "columns",
  "feature_grid",
  "rich_text",
  "heading",
  "paragraph",
  "image",
  "cta_button",
  "quote",
  "list",
  "code_block",
  "divider",
  "form",
]);

const CONTAINER_TYPES = new Set(["section", "columns", "feature_grid", "hero"]);
const BREAKPOINTS = ["desktop", "tablet", "mobile"];
const MAX_DEPTH = 12;
const MAX_BLOCKS = 500;
const MAX_TEXT_LENGTH = 50000;

function sanitizeString(value, field, maxLen = MAX_TEXT_LENGTH) {
  if (value === undefined || value === null) return "";
  if (typeof value !== "string") {
    throw httpError(400, "INVALID_BLOCK", `${field} must be a string`);
  }
  if (value.length > maxLen) {
    throw httpError(400, "INVALID_BLOCK", `${field} exceeds max length ${maxLen}`);
  }
  return value.replace(/\u0000/g, "");
}

function sanitizeResponsive(rawResponsive) {
  if (rawResponsive === undefined || rawResponsive === null) return undefined;
  if (typeof rawResponsive !== "object" || Array.isArray(rawResponsive)) {
    throw httpError(400, "INVALID_BLOCK", "responsive must be an object");
  }
  const clean = {};
  for (const bp of BREAKPOINTS) {
    if (rawResponsive[bp] === undefined) continue;
    const cfg = rawResponsive[bp];
    if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) {
      throw httpError(400, "INVALID_BLOCK", `responsive.${bp} must be an object`);
    }
    const entry = {};
    if (typeof cfg.hidden === "boolean") entry.hidden = cfg.hidden;
    if (Number.isInteger(cfg.columns) && cfg.columns >= 1 && cfg.columns <= 12) {
      entry.columns = cfg.columns;
    }
    if (typeof cfg.align === "string" && ["left", "center", "right"].includes(cfg.align)) {
      entry.align = cfg.align;
    }
    if (typeof cfg.padding === "string" && ["none", "sm", "md", "lg", "xl"].includes(cfg.padding)) {
      entry.padding = cfg.padding;
    }
    clean[bp] = entry;
  }
  return Object.keys(clean).length > 0 ? clean : undefined;
}

function sanitizeProps(type, rawProps) {
  const props = rawProps && typeof rawProps === "object" && !Array.isArray(rawProps) ? rawProps : {};

  switch (type) {
    case "hero": {
      const ctaUrl = props.ctaUrl ? sanitizeUrl(props.ctaUrl) : null;
      return {
        eyebrow: sanitizeString(props.eyebrow, "hero.eyebrow", 160),
        headline: sanitizeString(props.headline, "hero.headline", 300),
        subheadline: sanitizeString(props.subheadline, "hero.subheadline", 1000),
        ctaLabel: sanitizeString(props.ctaLabel, "hero.ctaLabel", 120),
        ...(ctaUrl ? { ctaUrl } : {}),
      };
    }
    case "section":
      return {
        anchor: sanitizeString(props.anchor, "section.anchor", 64).replace(/[^a-zA-Z0-9_-]/g, ""),
        variant: ["default", "muted", "accent", "dark"].includes(props.variant)
          ? props.variant
          : "default",
      };
    case "columns":
      return {
        count: Number.isInteger(props.count) && props.count >= 1 && props.count <= 6 ? props.count : 2,
        gap: ["sm", "md", "lg"].includes(props.gap) ? props.gap : "md",
      };
    case "feature_grid": {
      const items = Array.isArray(props.items)
        ? props.items.slice(0, 24).map((item, idx) => ({
            title: sanitizeString(item?.title, `feature_grid.items[${idx}].title`, 160),
            description: sanitizeString(
              item?.description,
              `feature_grid.items[${idx}].description`,
              600,
            ),
          }))
        : [];
      return {
        heading: sanitizeString(props.heading, "feature_grid.heading", 200),
        items,
      };
    }
    case "rich_text": {
      const rawHtml = sanitizeString(props.html ?? props.body ?? "", "rich_text.html", MAX_TEXT_LENGTH);
      return {
        html: sanitizeRichTextHtml(rawHtml),
      };
    }
    case "heading": {
      const level = Number.isInteger(props.level) && props.level >= 1 && props.level <= 6 ? props.level : 2;
      return {
        level,
        text: sanitizeString(props.text, "heading.text", 400),
      };
    }
    case "paragraph":
      return {
        text: sanitizeString(props.text, "paragraph.text", MAX_TEXT_LENGTH),
      };
    case "image": {
      const src = sanitizeUrl(props.src || "", { allowMailto: false });
      if (props.src && !src) {
        throw httpError(400, "UNSAFE_URL", "image.src must use an allowed http(s) or relative URL");
      }
      return {
        ...(src ? { src } : {}),
        alt: sanitizeString(props.alt, "image.alt", 400),
        caption: sanitizeString(props.caption, "image.caption", 500),
      };
    }
    case "cta_button": {
      const href = props.href ? sanitizeUrl(props.href, { allowMailto: true }) : null;
      return {
        label: sanitizeString(props.label, "cta_button.label", 120),
        ...(href ? { href } : {}),
        variant: ["primary", "secondary", "ghost"].includes(props.variant)
          ? props.variant
          : "primary",
      };
    }
    case "quote":
      return {
        text: sanitizeString(props.text, "quote.text", 2000),
        citation: sanitizeString(props.citation, "quote.citation", 200),
      };
    case "list": {
      const items = Array.isArray(props.items)
        ? props.items.slice(0, 100).map((it, idx) => sanitizeString(it, `list.items[${idx}]`, 500))
        : [];
      return {
        ordered: Boolean(props.ordered),
        items,
      };
    }
    case "code_block":
      return {
        language: sanitizeString(props.language, "code_block.language", 40).replace(/[^a-zA-Z0-9_+-]/g, ""),
        code: sanitizeString(props.code, "code_block.code", MAX_TEXT_LENGTH),
      };
    case "divider":
      return {};
    case "form": {
      const fields = Array.isArray(props.fields)
        ? props.fields.slice(0, 20).map((f, idx) => ({
            name: sanitizeString(f?.name, `form.fields[${idx}].name`, 64).replace(/[^a-zA-Z0-9_-]/g, ""),
            label: sanitizeString(f?.label, `form.fields[${idx}].label`, 120),
            type: ["text", "email", "textarea"].includes(f?.type) ? f.type : "text",
            required: Boolean(f?.required),
          }))
        : [];
      return {
        formId: sanitizeString(props.formId, "form.formId", 64).replace(/[^a-zA-Z0-9_-]/g, ""),
        submitLabel: sanitizeString(props.submitLabel || "Submit", "form.submitLabel", 80),
        fields,
      };
    }
    default:
      throw httpError(400, "UNSUPPORTED_BLOCK_TYPE", `Unsupported block type: ${type}`);
  }
}

export function validateAndSanitizeBlocks(rawBlocks) {
  if (!Array.isArray(rawBlocks)) {
    throw httpError(400, "INVALID_BLOCKS", "blocks must be an array");
  }

  let totalCount = 0;

  function walk(list, depth) {
    if (depth > MAX_DEPTH) {
      throw httpError(400, "BLOCK_DEPTH_EXCEEDED", `Block tree exceeds max depth of ${MAX_DEPTH}`);
    }
    return list.map((node, index) => {
      totalCount += 1;
      if (totalCount > MAX_BLOCKS) {
        throw httpError(400, "BLOCK_COUNT_EXCEEDED", `Block tree exceeds max count of ${MAX_BLOCKS}`);
      }
      if (!node || typeof node !== "object" || Array.isArray(node)) {
        throw httpError(400, "INVALID_BLOCK", `Block at index ${index} must be an object`);
      }
      const type = node.type;
      if (typeof type !== "string" || !ALLOWED_BLOCK_TYPES.has(type)) {
        throw httpError(400, "UNSUPPORTED_BLOCK_TYPE", `Unsupported block type: ${String(type)}`);
      }
      const id =
        typeof node.id === "string" && /^[a-zA-Z0-9_-]{1,64}$/.test(node.id)
          ? node.id
          : `blk_${depth}_${index}`;

      const clean = {
        id,
        type,
        props: sanitizeProps(type, node.props),
      };

      const responsive = sanitizeResponsive(node.responsive);
      if (responsive) {
        clean.responsive = responsive;
      }

      if (node.children !== undefined) {
        if (!Array.isArray(node.children)) {
          throw httpError(400, "INVALID_BLOCK", `Block ${id}.children must be an array`);
        }
        if (node.children.length > 0) {
          if (!CONTAINER_TYPES.has(type)) {
            throw httpError(
              400,
              "INVALID_BLOCK",
              `Block type "${type}" cannot contain child blocks`,
            );
          }
          clean.children = walk(node.children, depth + 1);
        }
      }

      return clean;
    });
  }

  return walk(rawBlocks, 0);
}

export function sanitizeSeo(rawSeo) {
  if (!rawSeo || typeof rawSeo !== "object" || Array.isArray(rawSeo)) {
    return {};
  }
  const clean = {};
  if (typeof rawSeo.description === "string") {
    clean.description = sanitizeString(rawSeo.description, "seo.description", 500);
  }
  if (typeof rawSeo.canonicalUrl === "string") {
    const url = sanitizeUrl(rawSeo.canonicalUrl, { allowMailto: false });
    if (url) clean.canonicalUrl = url;
  }
  if (typeof rawSeo.ogImage === "string") {
    const url = sanitizeUrl(rawSeo.ogImage, { allowMailto: false });
    if (url) clean.ogImage = url;
  }
  if (typeof rawSeo.noIndex === "boolean") {
    clean.noIndex = rawSeo.noIndex;
  }
  return clean;
}
