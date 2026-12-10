/**
 * Delegated QuantID-compatible HMAC-SHA256 JWT token utilities (zero external deps).
 *
 * Enforces:
 *   - HS256 only (explicitly rejects alg=none or unknown algorithms)
 *   - Strict audience verification (aud === "quant-sites")
 *   - Expiration & nbf checks
 *   - Mandatory org_id and sub claims
 */

import { createHmac, timingSafeEqual } from "node:crypto";
import { httpError } from "./util.mjs";

const EXPECTED_AUDIENCE = "quant-sites";
const DEFAULT_ISSUER = "https://id.quantrinity.in";

function b64urlEncode(input) {
  return Buffer.from(input, "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function b64urlDecode(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, "base64").toString("utf8");
}

function sign(data, secret) {
  return createHmac("sha256", secret)
    .update(data, "utf8")
    .digest("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function mintDelegatedToken(claims, secret, { ttlSeconds = 600, now = Date.now() } = {}) {
  const iat = Math.floor(now / 1000);
  const header = { alg: "HS256", typ: "JWT" };
  const payload = {
    iss: claims.iss ?? DEFAULT_ISSUER,
    aud: claims.aud ?? EXPECTED_AUDIENCE,
    sub: claims.sub,
    org_id: claims.org_id,
    scopes: Array.isArray(claims.scopes) ? claims.scopes : [],
    roles: Array.isArray(claims.roles) ? claims.roles : ["operator"],
    ...(claims.acr ? { acr: claims.acr } : {}),
    iat,
    exp: claims.exp ?? iat + ttlSeconds,
  };
  const encodedHeader = b64urlEncode(JSON.stringify(header));
  const encodedPayload = b64urlEncode(JSON.stringify(payload));
  const signature = sign(`${encodedHeader}.${encodedPayload}`, secret);
  return `${encodedHeader}.${encodedPayload}.${signature}`;
}

export function verifyDelegatedToken(token, secret, { now = Date.now(), expectedAudience = EXPECTED_AUDIENCE } = {}) {
  if (typeof token !== "string" || token.trim().length === 0) {
    throw httpError(401, "UNAUTHORIZED", "Missing bearer token");
  }
  const parts = token.trim().split(".");
  if (parts.length !== 3) {
    throw httpError(401, "INVALID_TOKEN", "Malformed JWT token");
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;

  let header;
  let payload;
  try {
    header = JSON.parse(b64urlDecode(encodedHeader));
    payload = JSON.parse(b64urlDecode(encodedPayload));
  } catch {
    throw httpError(401, "INVALID_TOKEN", "Invalid JWT encoding");
  }

  if (!header || header.alg !== "HS256") {
    throw httpError(401, "INVALID_TOKEN_ALG", "Only HS256 tokens are accepted");
  }

  const expectedSig = sign(`${encodedHeader}.${encodedPayload}`, secret);
  const sigBuf = Buffer.from(encodedSig, "utf8");
  const expectedBuf = Buffer.from(expectedSig, "utf8");
  if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
    throw httpError(401, "INVALID_TOKEN_SIGNATURE", "Token signature verification failed");
  }

  const nowSec = Math.floor(now / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) {
    throw httpError(401, "TOKEN_EXPIRED", "Delegated token has expired");
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 60) {
    throw httpError(401, "TOKEN_NOT_YET_VALID", "Delegated token is not yet valid");
  }
  if (payload.aud !== expectedAudience) {
    throw httpError(
      401,
      "INVALID_TOKEN_AUDIENCE",
      `Invalid token audience: expected ${expectedAudience}`,
    );
  }
  if (typeof payload.org_id !== "string" || payload.org_id.trim().length === 0) {
    throw httpError(403, "MISSING_ORG_CLAIM", "Token missing required org_id claim");
  }
  if (typeof payload.sub !== "string" || payload.sub.trim().length === 0) {
    throw httpError(401, "MISSING_SUB_CLAIM", "Token missing required sub claim");
  }

  return {
    org_id: payload.org_id.trim(),
    user_id: payload.sub.trim(),
    scopes: Array.isArray(payload.scopes) ? payload.scopes.map(String) : [],
    roles: Array.isArray(payload.roles) ? payload.roles.map(String) : [],
    acr: typeof payload.acr === "string" ? payload.acr : null,
    iss: payload.iss,
    aud: payload.aud,
  };
}
