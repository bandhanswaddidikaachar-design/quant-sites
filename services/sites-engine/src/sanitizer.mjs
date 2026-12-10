/**
 * Allowlist HTML & URL XSS/Script Sanitizer for QuantSites untrusted rich-text blocks.
 *
 * Security posture:
 *   - Strips executable/active elements and their content: script, style, iframe,
 *     object, embed, applet, svg, math, template, noscript, form, textarea, title.
 *   - Allows strictly a safe semantic subset of inline/block HTML tags.
 *   - Strips ALL event handlers (on*), style, srcdoc, formaction, and unknown attrs.
 *   - Decodes HTML entities and strips control/whitespace chars before verifying
 *     URL schemes against strict allowlist (https:, http:, mailto:, relative /, #).
 *   - Escapes stray angle brackets in text nodes and closes unclosed allowed tags.
 */

const ALLOWED_TAGS = new Set([
  "p",
  "br",
  "hr",
  "strong",
  "b",
  "em",
  "i",
  "u",
  "s",
  "code",
  "pre",
  "blockquote",
  "ul",
  "ol",
  "li",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "a",
  "span",
]);

const VOID_TAGS = new Set(["br", "hr"]);

const STRIP_WITH_CONTENT_TAGS = [
  "script",
  "style",
  "iframe",
  "object",
  "embed",
  "applet",
  "svg",
  "math",
  "template",
  "noscript",
  "form",
  "textarea",
  "title",
];

const NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  colon: ":",
  tab: "\t",
  newline: "\n",
};

export function escapeHtml(input) {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function decodeHtmlEntities(input) {
  return String(input ?? "").replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);?/g, (match, body) => {
    if (body[0] === "#") {
      const isHex = body[1] === "x" || body[1] === "X";
      const codePoint = Number.parseInt(isHex ? body.slice(2) : body.slice(1), isHex ? 16 : 10);
      if (Number.isInteger(codePoint) && codePoint > 0 && codePoint <= 0x10ffff) {
        try {
          return String.fromCodePoint(codePoint);
        } catch {
          return "";
        }
      }
      return "";
    }
    const named = NAMED_ENTITIES[body.toLowerCase()];
    return named !== undefined ? named : match;
  });
}

/**
 * Validates and normalizes a URL for href/src attributes.
 * Returns null if the URL uses an unsafe protocol (javascript:, data:, vbscript:, etc.).
 */
export function sanitizeUrl(rawUrl, { allowMailto = true } = {}) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  // Decode entities and remove ASCII control chars/whitespace when inspecting scheme
  const decoded = decodeHtmlEntities(trimmed);
  const schemeProbe = decoded.replace(/[\u0000-\u0020\u007f-\u009f]+/g, "");
  if (!schemeProbe) return null;

  // Relative paths (/foo, #anchor, ?query) — reject protocol-relative //evil.com
  if (schemeProbe.startsWith("/") && !schemeProbe.startsWith("//")) {
    return trimmed;
  }
  if (schemeProbe.startsWith("#")) {
    return trimmed;
  }

  const colonIdx = schemeProbe.indexOf(":");
  if (colonIdx === -1) {
    // Reject bare scheme-less strings containing backslashes or suspicious patterns
    if (schemeProbe.startsWith("//") || schemeProbe.includes("\\")) {
      return null;
    }
    return trimmed;
  }

  const scheme = schemeProbe.slice(0, colonIdx).toLowerCase();
  if (scheme === "https" || scheme === "http") {
    try {
      const parsed = new URL(decoded.trim());
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.toString();
      }
    } catch {
      return null;
    }
    return null;
  }
  if (allowMailto && scheme === "mailto") {
    // Ensure no control characters or newlines in mailto
    if (/[\r\n\u0000-\u001f]/.test(decoded)) return null;
    return decoded.trim();
  }
  return null;
}

function parseAttributes(attrSource) {
  const attrs = new Map();
  const re = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrSource)) !== null) {
    const name = m[1].toLowerCase();
    const value = m[2] ?? m[3] ?? m[4] ?? "";
    if (!attrs.has(name)) {
      attrs.set(name, value);
    }
  }
  return attrs;
}

function stripDangerousSubtrees(html) {
  let out = String(html ?? "").replace(/\u0000/g, "");
  let prev;
  // Loop until fixed point to neutralize nested tricks like <scr<script>ipt>
  do {
    prev = out;
    // Remove HTML comments
    out = out.replace(/<!--[\s\S]*?(?:-->|$)/g, "");
    for (const tag of STRIP_WITH_CONTENT_TAGS) {
      // 1. Strip complete paired dangerous elements including all inner content
      const pairedRe = new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}\\s*>`, "gi");
      out = out.replace(pairedRe, "");
      // 2. Strip unclosed dangerous opening tag + trailing non-tag text (never consuming sibling tags)
      const unclosedRe = new RegExp(`<${tag}\\b[^>]*>[^<]*`, "gi");
      out = out.replace(unclosedRe, "");
      // 3. Strip stray closing tags
      const strayCloseRe = new RegExp(`<\\/${tag}\\s*>`, "gi");
      out = out.replace(strayCloseRe, "");
    }
  } while (out !== prev);
  return out;
}

/**
 * Sanitizes untrusted rich-text HTML against a strict allowlist.
 * Guarantees deterministic, XSS-free HTML output.
 */
export function sanitizeRichTextHtml(rawHtml) {
  if (typeof rawHtml !== "string" || rawHtml.length === 0) {
    return "";
  }

  const cleaned = stripDangerousSubtrees(rawHtml);
  const out = [];
  const openStack = [];

  const tokenRe = /<(\/)?([a-zA-Z][a-zA-Z0-9:-]*)((?:\s+[^<>]*?)?)(\/)?>/g;
  let lastIndex = 0;
  let match;

  while ((match = tokenRe.exec(cleaned)) !== null) {
    if (match.index > lastIndex) {
      out.push(escapeHtml(decodeHtmlEntities(cleaned.slice(lastIndex, match.index))));
    }
    lastIndex = tokenRe.lastIndex;

    const isClosing = Boolean(match[1]);
    const tagName = match[2].toLowerCase();
    const attrSource = match[3] || "";

    if (!ALLOWED_TAGS.has(tagName)) {
      // Unknown or disallowed tag: drop the tag wrapper completely
      continue;
    }

    if (VOID_TAGS.has(tagName)) {
      if (!isClosing) {
        out.push(`<${tagName}>`);
      }
      continue;
    }

    if (isClosing) {
      const idx = openStack.lastIndexOf(tagName);
      if (idx !== -1) {
        while (openStack.length > idx) {
          out.push(`</${openStack.pop()}>`);
        }
      }
      continue;
    }

    // Opening allowed tag
    if (tagName === "a") {
      const attrs = parseAttributes(attrSource);
      const safeHref = sanitizeUrl(attrs.get("href") || "", { allowMailto: true });
      const safeTitle = attrs.has("title") ? decodeHtmlEntities(attrs.get("title")).trim() : "";
      const targetBlank = (attrs.get("target") || "").trim().toLowerCase() === "_blank";

      const renderedAttrs = [];
      if (safeHref) {
        renderedAttrs.push(`href="${escapeHtml(safeHref)}"`);
      }
      if (safeTitle) {
        renderedAttrs.push(`title="${escapeHtml(safeTitle)}"`);
      }
      if (safeHref && (targetBlank || safeHref.startsWith("http://") || safeHref.startsWith("https://"))) {
        if (targetBlank) {
          renderedAttrs.push(`target="_blank"`);
        }
        renderedAttrs.push(`rel="noopener noreferrer"`);
      }
      out.push(renderedAttrs.length > 0 ? `<a ${renderedAttrs.join(" ")}>` : "<a>");
    } else {
      out.push(`<${tagName}>`);
    }
    openStack.push(tagName);
  }

  if (lastIndex < cleaned.length) {
    out.push(escapeHtml(decodeHtmlEntities(cleaned.slice(lastIndex))));
  }

  while (openStack.length > 0) {
    out.push(`</${openStack.pop()}>`);
  }

  return out.join("").trim();
}
