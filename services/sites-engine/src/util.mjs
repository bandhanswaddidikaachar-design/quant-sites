/**
 * Shared deterministic primitives for QuantSites Engine (zero external deps).
 */

import { createHash, randomBytes, randomUUID } from "node:crypto";

export function httpError(status, code, message, details = undefined) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details !== undefined) {
    err.details = details;
  }
  return err;
}

export function newId(prefix) {
  return `${prefix}_${randomUUID().replace(/-/g, "")}`;
}

export function randomHex(bytes = 16) {
  return randomBytes(bytes).toString("hex");
}

export function nowIso(now = Date.now()) {
  return new Date(now).toISOString();
}

export function sha256Hex(input) {
  return createHash("sha256").update(String(input), "utf8").digest("hex");
}

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys).
 */
export function canonicalJson(value) {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean" || typeof value === "number") {
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`);
    return `{${entries.join(",")}}`;
  }
  throw httpError(400, "UNSERIALIZABLE_VALUE", `Unsupported value type: ${typeof value}`);
}

export function assertNonEmptyString(value, fieldName, maxLength = 256) {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw httpError(400, "VALIDATION_ERROR", `${fieldName} must be a non-empty string`);
  }
  const trimmed = value.trim();
  if (trimmed.length > maxLength) {
    throw httpError(400, "VALIDATION_ERROR", `${fieldName} exceeds max length of ${maxLength}`);
  }
  return trimmed;
}

const SLUG_RE = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const PAGE_SLUG_RE = /^(\/|[a-z0-9](?:[a-z0-9/-]{0,126}[a-z0-9])?)$/;

export function normalizeSiteSlug(raw) {
  const value = assertNonEmptyString(raw, "slug", 64).toLowerCase();
  if (!SLUG_RE.test(value)) {
    throw httpError(
      400,
      "INVALID_SLUG",
      "Site slug must contain lowercase letters, digits, or hyphens (1-64 chars)",
    );
  }
  return value;
}

export function normalizePageSlug(raw) {
  const value = assertNonEmptyString(raw, "slug", 128).toLowerCase();
  if (value === "/") return "/";
  const trimmed = value.replace(/^\/+|\/+$/g, "");
  if (!PAGE_SLUG_RE.test(trimmed) || trimmed.includes("//") || trimmed.includes("..")) {
    throw httpError(
      400,
      "INVALID_SLUG",
      "Page slug must be '/' or lowercase alphanumeric path segments separated by '/'",
    );
  }
  return trimmed;
}
