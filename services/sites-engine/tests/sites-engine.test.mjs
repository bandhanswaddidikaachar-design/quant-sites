import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { buildDeterministicExport } from "../src/exporter.mjs";
import { createSitesEngineServer } from "../src/server.mjs";
import { mintDelegatedToken } from "../src/tokens.mjs";

const TEST_SECRET = "test-quant-sites-hmac-secret-0123456789abcdef";

async function startTestServer(options = {}) {
  const instance = createSitesEngineServer({
    tokenSecret: TEST_SECRET,
    ...options,
  });
  await new Promise((resolve) => instance.server.listen(0, "127.0.0.1", resolve));
  const address = instance.server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return { ...instance, baseUrl };
}

function makeToken(claims = {}, opts = {}) {
  return mintDelegatedToken(
    {
      sub: claims.sub ?? "usr_alice",
      org_id: claims.org_id ?? "org_alpha",
      scopes: claims.scopes ?? ["sites.read", "sites.write"],
      roles: claims.roles ?? ["admin"],
      ...(claims.acr !== undefined ? { acr: claims.acr } : {}),
      ...(claims.aud !== undefined ? { aud: claims.aud } : {}),
      ...(claims.exp !== undefined ? { exp: claims.exp } : {}),
    },
    TEST_SECRET,
    opts,
  );
}

async function api(baseUrl, method, path, { token, body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  if (token) reqHeaders.authorization = `Bearer ${token}`;
  if (body !== undefined) reqHeaders["content-type"] = "application/json";
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: reqHeaders,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const contentType = res.headers.get("content-type") || "";
  const parsed = contentType.includes("application/json")
    ? await res.json()
    : await res.text();
  return { status: res.status, headers: res.headers, body: parsed };
}

test("1. SQLite WAL persistence survives close/reopen & enforces immutability triggers", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "quant-sites-wal-"));
  const dbPath = join(tempDir, "sites.sqlite");
  const token = makeToken();

  let siteId;
  let pageId;
  let versionId;
  let versionHash;

  try {
    // Boot #1: write site, page, immutable publish version
    const srv1 = await startTestServer({ dbPath });
    try {
      const health = await api(srv1.baseUrl, "GET", "/healthz");
      assert.equal(health.status, 200);
      assert.equal(health.body.status, "ok");
      assert.equal(health.body.sqlite_journal_mode.toLowerCase(), "wal");

      const siteRes = await api(srv1.baseUrl, "POST", "/v1/sites", {
        token,
        body: { slug: "acme-hq", name: "Acme HQ", default_locale: "en-IN" },
      });
      assert.equal(siteRes.status, 201);
      siteId = siteRes.body.site.id;

      const pageRes = await api(srv1.baseUrl, "POST", `/v1/sites/${siteId}/pages`, {
        token,
        body: {
          slug: "/",
          title: "Welcome to Acme",
          blocks: [
            {
              id: "hero_1",
              type: "hero",
              props: {
                headline: "Build with QuantSites",
                subheadline: "Persistent WAL snapshot test",
                ctaLabel: "Get Started",
                ctaUrl: "https://sites.quantrinity.in/start",
              },
            },
          ],
        },
      });
      assert.equal(pageRes.status, 201);
      pageId = pageRes.body.page.id;

      const pubRes = await api(
        srv1.baseUrl,
        "POST",
        `/v1/sites/${siteId}/pages/${pageId}/publish`,
        { token, body: { note: "Initial WAL launch" } },
      );
      assert.equal(pubRes.status, 201);
      versionId = pubRes.body.version.id;
      versionHash = pubRes.body.version.content_sha256;

      // Immutability triggers must reject UPDATE and DELETE on publish_versions
      assert.throws(
        () => srv1.db.prepare("UPDATE publish_versions SET title = 'tampered' WHERE id = ?").run(versionId),
        /publish_versions is immutable/,
      );
      assert.throws(
        () => srv1.db.prepare("DELETE FROM publish_versions WHERE id = ?").run(versionId),
        /publish_versions is immutable/,
      );
    } finally {
      await srv1.close();
    }

    // Boot #2: reopen same WAL database and confirm durable state
    const srv2 = await startTestServer({ dbPath });
    try {
      const siteGet = await api(srv2.baseUrl, "GET", `/v1/sites/${siteId}`, { token });
      assert.equal(siteGet.status, 200);
      assert.equal(siteGet.body.site.slug, "acme-hq");

      const exportRes = await api(
        srv2.baseUrl,
        "GET",
        `/v1/sites/${siteId}/pages/${pageId}/export?format=bundle`,
        { token },
      );
      assert.equal(exportRes.status, 200);
      assert.equal(exportRes.body.version_id, versionId);
      assert.equal(exportRes.body.content_sha256, versionHash);
      assert.match(exportRes.body.rendered_html, /Build with QuantSites/);
    } finally {
      await srv2.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("2. Draft -> Publish -> Instant Rollback versioning & multi-tenant isolation", async () => {
  const srv = await startTestServer({ dbPath: ":memory:" });
  const alphaToken = makeToken({ org_id: "org_alpha", sub: "usr_alice" });
  const betaToken = makeToken({ org_id: "org_beta", sub: "usr_bob" });

  try {
    const siteRes = await api(srv.baseUrl, "POST", "/v1/sites", {
      token: alphaToken,
      body: { slug: "marketing", name: "Alpha Marketing" },
    });
    assert.equal(siteRes.status, 201);
    const siteId = siteRes.body.site.id;

    // Cross-tenant read must fail closed
    const crossSite = await api(srv.baseUrl, "GET", `/v1/sites/${siteId}`, { token: betaToken });
    assert.equal(crossSite.status, 404);

    // Create draft page
    const pageRes = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages`, {
      token: alphaToken,
      body: {
        slug: "pricing",
        title: "Pricing v1",
        blocks: [{ id: "h1", type: "heading", props: { level: 1, text: "Starter Plan v1" } }],
      },
    });
    assert.equal(pageRes.status, 201);
    const pageId = pageRes.body.page.id;
    assert.equal(pageRes.body.page.status, "DRAFT");
    assert.equal(pageRes.body.page.published_version_id, null);

    // Export before first publish must fail 404
    const prePubExport = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/export?format=html`,
      { token: alphaToken },
    );
    assert.equal(prePubExport.status, 404);
    assert.equal(prePubExport.body.code, "PAGE_NOT_PUBLISHED");

    // Publish v1
    const pub1 = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages/${pageId}/publish`, {
      token: alphaToken,
      body: { note: "Launch v1" },
    });
    assert.equal(pub1.status, 201);
    assert.equal(pub1.body.version.version_number, 1);
    const v1Hash = pub1.body.version.content_sha256;

    // Edit draft to v2 without publishing -> live export still serves v1
    const draft2 = await api(srv.baseUrl, "PUT", `/v1/sites/${siteId}/pages/${pageId}/draft`, {
      token: alphaToken,
      body: {
        title: "Pricing v2",
        blocks: [{ id: "h1", type: "heading", props: { level: 1, text: "Enterprise Plan v2" } }],
      },
    });
    assert.equal(draft2.status, 200);
    assert.equal(draft2.body.page.draft_revision, 2);

    const stillV1 = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/export?format=html`,
      { token: alphaToken },
    );
    assert.equal(stillV1.status, 200);
    assert.match(stillV1.body, /Starter Plan v1/);
    assert.doesNotMatch(stillV1.body, /Enterprise Plan v2/);

    // Publish v2
    const pub2 = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages/${pageId}/publish`, {
      token: alphaToken,
      body: { note: "Launch v2" },
    });
    assert.equal(pub2.status, 201);
    assert.equal(pub2.body.version.version_number, 2);
    assert.notEqual(pub2.body.version.content_sha256, v1Hash);

    const liveV2 = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/export?format=html`,
      { token: alphaToken },
    );
    assert.match(liveV2.body, /Enterprise Plan v2/);

    // Instant rollback to immutable v1
    const rb = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages/${pageId}/rollback`, {
      token: alphaToken,
      body: { target_version_number: 1, reason: "Revert pricing typo" },
    });
    assert.equal(rb.status, 200);
    assert.equal(rb.body.active_version.version_number, 1);
    assert.equal(rb.body.active_version.content_sha256, v1Hash);
    assert.equal(rb.body.page.published_version.version_number, 1);

    // Live export now instantaneously serves v1
    const afterRb = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/export?format=html`,
      { token: alphaToken },
    );
    assert.equal(afterRb.status, 200);
    assert.match(afterRb.body, /Starter Plan v1/);
    assert.equal(afterRb.headers.get("etag"), `"${v1Hash}"`);

    // Both immutable versions & full event history remain intact
    const versionsRes = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/versions`,
      { token: alphaToken },
    );
    assert.equal(versionsRes.status, 200);
    assert.equal(versionsRes.body.versions.length, 2);
    assert.deepEqual(
      versionsRes.body.events.map((e) => e.action),
      ["PUBLISH", "PUBLISH", "ROLLBACK"],
    );

    // Cross-tenant export & rollback fail closed
    const crossExport = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/export?format=html`,
      { token: betaToken },
    );
    assert.equal(crossExport.status, 404);
  } finally {
    await srv.close();
  }
});

test("3. XSS/script sanitization on untrusted rich-text blocks & deterministic HTML/JSON export", async () => {
  const srv = await startTestServer({ dbPath: ":memory:" });
  const token = makeToken();

  try {
    const siteRes = await api(srv.baseUrl, "POST", "/v1/sites", {
      token,
      body: { slug: "sec-demo", name: "Security Demo" },
    });
    const siteId = siteRes.body.site.id;

    // Disallowed raw HTML block type must be rejected
    const badBlockRes = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages`, {
      token,
      body: {
        slug: "bad",
        title: "Bad Block",
        blocks: [{ id: "b1", type: "raw_html", props: { html: "<script>alert(1)</script>" } }],
      },
    });
    assert.equal(badBlockRes.status, 400);
    assert.equal(badBlockRes.body.code, "UNSUPPORTED_BLOCK_TYPE");

    // Untrusted rich-text block loaded with XSS payloads
    const xssRichText = [
      `<p onclick="alert(1)" onmouseover=evil()>Hello <strong>World</strong></p>`,
      `<script>alert("xss-1")</script>`,
      `<scr<script>ipt>alert("xss-nested")</scr</script>ipt>`,
      `<iframe src="javascript:alert(2)"></iframe>`,
      `<svg onload="alert(3)"><script>alert(4)</script></svg>`,
      `<style>body{background:url(javascript:alert(5))}</style>`,
      `<img src="x" onerror="alert(6)">`,
      `<a href="javascript:alert(7)" onclick="steal()">Evil JS Link</a>`,
      `<a href="&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;:alert(8)">Entity JS Link</a>`,
      `<a href="data:text/html,<script>alert(9)</script>">Data URI Link</a>`,
      `<a href="https://docs.quantrinity.in/sites" target="_blank" onclick="nope()">Docs Link</a>`,
    ].join("");

    const pageRes = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages`, {
      token,
      body: {
        slug: "xss-test",
        title: `Safe <script>alert(0)</script> Title`,
        blocks: [
          {
            id: "rt_1",
            type: "rich_text",
            props: { html: xssRichText },
            responsive: { mobile: { padding: "sm", align: "left" } },
          },
          {
            id: "cta_1",
            type: "cta_button",
            props: { label: "Bad CTA", href: "javascript:alert(10)" },
          },
        ],
      },
    });
    assert.equal(pageRes.status, 201);
    const pageId = pageRes.body.page.id;

    const pub = await api(srv.baseUrl, "POST", `/v1/sites/${siteId}/pages/${pageId}/publish`, {
      token,
      body: {},
    });
    assert.equal(pub.status, 201);

    const htmlRes = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${siteId}/pages/${pageId}/export?format=html`,
      { token },
    );
    assert.equal(htmlRes.status, 200);
    const html = htmlRes.body;

    // Must contain ZERO executable tags, event handlers, or unsafe schemes
    assert.doesNotMatch(html, /<script/i);
    assert.doesNotMatch(html, /<iframe/i);
    assert.doesNotMatch(html, /<svg/i);
    assert.doesNotMatch(html, /<style/i);
    assert.doesNotMatch(html, /\bon\w+\s*=/i);
    assert.doesNotMatch(html, /javascript:/i);
    assert.doesNotMatch(html, /data:text\/html/i);

    // Safe formatting, escaped title, and safe link with rel=noopener noreferrer preserved
    assert.match(html, /<p>Hello <strong>World<\/strong><\/p>/);
    assert.match(
      html,
      /<a href="https:\/\/docs\.quantrinity\.in\/sites" target="_blank" rel="noopener noreferrer">Docs Link<\/a>/,
    );
    assert.match(html, /Safe &lt;script&gt;alert\(0\)&lt;\/script&gt; Title/);
    assert.match(htmlRes.headers.get("content-security-policy") || "", /default-src 'none'/);

    // Determinism check: identical inputs with reversed object key order produce exact same digest
    const expA = buildDeterministicExport({
      siteSlug: "sec-demo",
      siteName: "Security Demo",
      locale: "en-IN",
      pageSlug: "det",
      title: "Deterministic",
      seo: { description: "Desc", noIndex: false },
      blocks: [
        {
          id: "b1",
          type: "hero",
          props: { headline: "Hello", subheadline: "Sub", eyebrow: "Top", ctaLabel: "Go", ctaUrl: "/go" },
        },
      ],
    });
    const expB = buildDeterministicExport({
      siteSlug: "sec-demo",
      siteName: "Security Demo",
      locale: "en-IN",
      pageSlug: "det",
      title: "Deterministic",
      seo: { noIndex: false, description: "Desc" },
      blocks: [
        {
          type: "hero",
          id: "b1",
          props: { ctaUrl: "/go", ctaLabel: "Go", eyebrow: "Top", subheadline: "Sub", headline: "Hello" },
        },
      ],
    });
    assert.equal(expA.canonicalJson, expB.canonicalJson);
    assert.equal(expA.renderedHtml, expB.renderedHtml);
    assert.equal(expA.contentSha256, expB.contentSha256);
  } finally {
    await srv.close();
  }
});

test("4. Custom Domain DNS/TXT ownership verification & TLS provisioning state machine", async () => {
  const dnsZone = new Map();
  const srv = await startTestServer({
    dbPath: ":memory:",
    resolveTxt: async (recordName) => {
      if (!dnsZone.has(recordName)) {
        const err = new Error(`ENOTFOUND ${recordName}`);
        err.code = "ENOTFOUND";
        throw err;
      }
      return dnsZone.get(recordName);
    },
  });
  const alphaToken = makeToken({ org_id: "org_alpha", sub: "usr_alice" });
  const betaToken = makeToken({ org_id: "org_beta", sub: "usr_bob" });

  try {
    const siteA = (
      await api(srv.baseUrl, "POST", "/v1/sites", {
        token: alphaToken,
        body: { slug: "brand-a", name: "Brand A" },
      })
    ).body.site;
    const siteB = (
      await api(srv.baseUrl, "POST", "/v1/sites", {
        token: betaToken,
        body: { slug: "brand-b", name: "Brand B" },
      })
    ).body.site;

    // Reserved or invalid hostnames rejected
    const badHost = await api(srv.baseUrl, "POST", `/v1/sites/${siteA.id}/domains`, {
      token: alphaToken,
      body: { hostname: "hijack.quantrinity.in" },
    });
    assert.equal(badHost.status, 400);
    assert.equal(badHost.body.code, "RESERVED_HOSTNAME");

    // Register domain -> PENDING_DNS
    const reg = await api(srv.baseUrl, "POST", `/v1/sites/${siteA.id}/domains`, {
      token: alphaToken,
      body: { hostname: "WWW.ACME-BRAND.EXAMPLE." },
    });
    assert.equal(reg.status, 201);
    const domain = reg.body.domain;
    assert.equal(domain.hostname, "www.acme-brand.example");
    assert.equal(domain.status, "PENDING_DNS");
    assert.equal(domain.dns_instructions.txt_name, "_quant-sites-verify.www.acme-brand.example");
    assert.match(domain.dns_instructions.txt_value, /^qs-verify=[0-9a-f]{32}$/);

    // Cross-tenant hijack of same hostname fails closed (409)
    const hijack = await api(srv.baseUrl, "POST", `/v1/sites/${siteB.id}/domains`, {
      token: betaToken,
      body: { hostname: "www.acme-brand.example" },
    });
    assert.equal(hijack.status, 409);
    assert.equal(hijack.body.code, "DOMAIN_ALREADY_REGISTERED");

    // TLS provisioning BEFORE DNS verification MUST fail closed (409)
    const prematureTls = await api(
      srv.baseUrl,
      "POST",
      `/v1/sites/${siteA.id}/domains/${domain.id}/provision-tls`,
      { token: alphaToken },
    );
    assert.equal(prematureTls.status, 409);
    assert.equal(prematureTls.body.code, "DOMAIN_NOT_VERIFIED");

    // Verify DNS with missing TXT fails closed (422) and remains PENDING_DNS
    const missingTxt = await api(
      srv.baseUrl,
      "POST",
      `/v1/sites/${siteA.id}/domains/${domain.id}/verify`,
      { token: alphaToken },
    );
    assert.equal(missingTxt.status, 422);
    assert.equal(missingTxt.body.code, "DNS_TXT_VERIFICATION_FAILED");

    // Verify DNS with wrong TXT fails closed (422)
    dnsZone.set(domain.dns_instructions.txt_name, [["qs-verify=wrongtoken0000000000000000000000"]]);
    const wrongTxt = await api(
      srv.baseUrl,
      "POST",
      `/v1/sites/${siteA.id}/domains/${domain.id}/verify`,
      { token: alphaToken },
    );
    assert.equal(wrongTxt.status, 422);

    // Publish correct TXT record -> PENDING_DNS -> VERIFIED
    dnsZone.set(domain.dns_instructions.txt_name, [[domain.dns_instructions.txt_value]]);
    const verified = await api(
      srv.baseUrl,
      "POST",
      `/v1/sites/${siteA.id}/domains/${domain.id}/verify`,
      { token: alphaToken },
    );
    assert.equal(verified.status, 200);
    assert.equal(verified.body.verified, true);
    assert.equal(verified.body.domain.status, "VERIFIED");
    assert.ok(verified.body.domain.verified_at);

    // Provision TLS -> VERIFIED -> ACTIVE_TLS
    const active = await api(
      srv.baseUrl,
      "POST",
      `/v1/sites/${siteA.id}/domains/${domain.id}/provision-tls`,
      { token: alphaToken },
    );
    assert.equal(active.status, 200);
    assert.equal(active.body.provisioned, true);
    assert.equal(active.body.domain.status, "ACTIVE_TLS");
    assert.ok(active.body.domain.tls.serial);
    assert.equal(active.body.domain.tls.fingerprint_sha256.length, 64);
    assert.ok(active.body.domain.tls.expires_at);
  } finally {
    await srv.close();
  }
});

test("5. Fail-closed /mcp gating: Consent Sheet draft proposals & NEVER auto-publishing to prod", async () => {
  const srv = await startTestServer({ dbPath: ":memory:" });
  const readOnlyToken = makeToken({ scopes: ["sites.read"] });
  const writeToken = makeToken({ scopes: ["sites.read", "sites.write"] });
  const stepUpWriteToken = makeToken({
    scopes: ["sites.read", "sites.write"],
    acr: "urn:quant:mfa",
  });
  const wrongAudToken = makeToken({ aud: "quant-commerce" });
  const expiredToken = makeToken({ exp: Math.floor(Date.now() / 1000) - 30 });

  try {
    // Seed a site & published page v1
    const site = (
      await api(srv.baseUrl, "POST", "/v1/sites", {
        token: writeToken,
        body: { slug: "quanti-site", name: "Quanti Site" },
      })
    ).body.site;

    const page = (
      await api(srv.baseUrl, "POST", `/v1/sites/${site.id}/pages`, {
        token: writeToken,
        body: {
          slug: "landing",
          title: "Landing v1",
          blocks: [{ id: "h1", type: "heading", props: { level: 1, text: "Original Live v1" } }],
        },
      })
    ).body.page;

    const pub1 = await api(srv.baseUrl, "POST", `/v1/sites/${site.id}/pages/${page.id}/publish`, {
      token: writeToken,
      body: { note: "Initial prod" },
    });
    assert.equal(pub1.status, 201);
    const liveV1Id = pub1.body.version.id;

    // Wrong audience & expired tokens rejected 401
    const badAud = await api(srv.baseUrl, "POST", "/mcp", {
      token: wrongAudToken,
      body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
    });
    assert.equal(badAud.status, 401);
    assert.equal(badAud.body.code, "INVALID_TOKEN_AUDIENCE");

    const expRes = await api(srv.baseUrl, "POST", "/mcp", {
      token: expiredToken,
      body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
    });
    assert.equal(expRes.status, 401);
    assert.equal(expRes.body.code, "TOKEN_EXPIRED");

    // tools/list works for valid delegated token
    const listTools = await api(srv.baseUrl, "POST", "/mcp", {
      token: readOnlyToken,
      body: { jsonrpc: "2.0", id: 2, method: "tools/list" },
    });
    assert.equal(listTools.status, 200);
    assert.equal(listTools.body.result.tools.length, 4);

    // Read tool succeeds with sites.read
    const mcpRead = await api(srv.baseUrl, "POST", "/mcp", {
      token: readOnlyToken,
      body: {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "sites.pages.list", arguments: { site_id: site.id } },
      },
    });
    assert.equal(mcpRead.status, 200);
    assert.equal(mcpRead.body.result.data.pages.length, 1);

    // Cross-tenant org spoofing in args fails closed
    const spoofOrg = await api(srv.baseUrl, "POST", "/mcp", {
      token: readOnlyToken,
      body: {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "sites.pages.list", arguments: { org_id: "org_victim" } },
      },
    });
    assert.equal(spoofOrg.status, 403);
    assert.equal(spoofOrg.body.error.code, "CROSS_TENANT_DENIED");

    // Write tool without sites.write fails closed (403 INSUFFICIENT_SCOPE)
    const proposalArgs = {
      site_id: site.id,
      page_id: page.id,
      title: "AI Proposed Draft",
      blocks: [
        { id: "h1", type: "heading", props: { level: 1, text: "AI Draft Proposal" } },
        { id: "rt", type: "rich_text", props: { html: "<p>Draft copy</p><script>evil()</script>" } },
      ],
    };
    const noScope = await api(srv.baseUrl, "POST", "/mcp", {
      token: readOnlyToken,
      body: {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "sites.page.propose_draft_blocks", arguments: proposalArgs },
      },
    });
    assert.equal(noScope.status, 403);
    assert.equal(noScope.body.error.code, "INSUFFICIENT_SCOPE");

    // Write tool WITHOUT Consent Sheet grant fails closed (403 CONSENT_REQUIRED)
    const noConsent = await api(srv.baseUrl, "POST", "/mcp", {
      token: writeToken,
      body: {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "sites.page.propose_draft_blocks", arguments: proposalArgs },
      },
    });
    assert.equal(noConsent.status, 403);
    assert.equal(noConsent.body.error.code, "CONSENT_REQUIRED");

    // Mint Consent Sheet grant for draft proposal
    const draftGrant = await api(srv.baseUrl, "POST", "/v1/consent/grants", {
      token: writeToken,
      body: {
        tool: "sites.page.propose_draft_blocks",
        arguments: proposalArgs,
        diff_summary: "Update landing draft with AI hero + copy blocks",
      },
    });
    assert.equal(draftGrant.status, 201);

    // Tampering with arguments after consent MUST fail closed (403 CONSENT_ARGS_MISMATCH)
    const tampered = await api(srv.baseUrl, "POST", "/mcp", {
      token: writeToken,
      headers: { "x-quant-consent": draftGrant.body.consent_token },
      body: {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "sites.page.propose_draft_blocks",
          arguments: { ...proposalArgs, title: "Tampered Title" },
        },
      },
    });
    assert.equal(tampered.status, 403);
    assert.equal(tampered.body.error.code, "CONSENT_ARGS_MISMATCH");

    // Valid Consent Sheet grant succeeds -> modifies DRAFT ONLY and NEVER publishes to prod
    const appliedDraft = await api(srv.baseUrl, "POST", "/mcp", {
      token: writeToken,
      headers: { "x-quant-consent": draftGrant.body.consent_token },
      body: {
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: { name: "sites.page.propose_draft_blocks", arguments: proposalArgs },
      },
    });
    assert.equal(appliedDraft.status, 200);
    assert.equal(appliedDraft.body.result.data.published_to_prod, false);
    assert.equal(appliedDraft.body.result.data.page.draft_revision, 2);
    assert.equal(appliedDraft.body.result.data.page.published_version_id, liveV1Id);

    // Confirm production HTML still serves v1 untouched
    const prodStillV1 = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${site.id}/pages/${page.id}/export?format=html`,
      { token: writeToken },
    );
    assert.match(prodStillV1.body, /Original Live v1/);
    assert.doesNotMatch(prodStillV1.body, /AI Draft Proposal/);

    // Replaying the consumed single-use consent token MUST fail closed (409 CONSENT_ALREADY_USED)
    const replay = await api(srv.baseUrl, "POST", "/mcp", {
      token: writeToken,
      headers: { "x-quant-consent": draftGrant.body.consent_token },
      body: {
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "sites.page.propose_draft_blocks", arguments: proposalArgs },
      },
    });
    assert.equal(replay.status, 409);
    assert.equal(replay.body.error.code, "CONSENT_ALREADY_USED");

    // FAIL-CLOSED PUBLISH GATING:
    const publishArgs = { site_id: site.id, page_id: page.id, note: "Human-approved release" };

    // 1) Without step-up MFA -> 403 STEP_UP_REQUIRED
    const pubNoStepUp = await api(srv.baseUrl, "POST", "/mcp", {
      token: writeToken,
      body: {
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "sites.page.publish", arguments: publishArgs },
      },
    });
    assert.equal(pubNoStepUp.status, 403);
    assert.equal(pubNoStepUp.body.error.code, "STEP_UP_REQUIRED");

    // 2) Minting publish consent WITHOUT explicit user_confirmed_publish -> 403
    const unconfirmedGrant = await api(srv.baseUrl, "POST", "/v1/consent/grants", {
      token: stepUpWriteToken,
      body: {
        tool: "sites.page.publish",
        arguments: publishArgs,
        diff_summary: "Publish landing page",
        user_confirmed_publish: false,
      },
    });
    assert.equal(unconfirmedGrant.status, 403);
    assert.equal(unconfirmedGrant.body.code, "USER_PUBLISH_CONFIRMATION_REQUIRED");

    // 3) Calling sites.page.publish with step-up MFA but NO consent grant -> 403 CONSENT_REQUIRED
    const pubNoConsent = await api(srv.baseUrl, "POST", "/mcp", {
      token: stepUpWriteToken,
      body: {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "sites.page.publish", arguments: publishArgs },
      },
    });
    assert.equal(pubNoConsent.status, 403);
    assert.equal(pubNoConsent.body.error.code, "CONSENT_REQUIRED");

    // 4) Human confirms on Consent Sheet with step-up MFA -> mint grant & publish succeeds!
    const confirmedGrant = await api(srv.baseUrl, "POST", "/v1/consent/grants", {
      token: stepUpWriteToken,
      body: {
        tool: "sites.page.publish",
        arguments: publishArgs,
        diff_summary: "Publish landing page v2 to production",
        user_confirmed_publish: true,
      },
    });
    assert.equal(confirmedGrant.status, 201);
    assert.equal(confirmedGrant.body.user_confirmed_publish, true);
    assert.equal(confirmedGrant.body.step_up_verified, true);

    const pubConfirmed = await api(srv.baseUrl, "POST", "/mcp", {
      token: stepUpWriteToken,
      headers: { "x-quant-consent": confirmedGrant.body.consent_token },
      body: {
        jsonrpc: "2.0",
        id: 12,
        method: "tools/call",
        params: { name: "sites.page.publish", arguments: publishArgs },
      },
    });
    assert.equal(pubConfirmed.status, 200);
    assert.equal(pubConfirmed.body.result.data.version.version_number, 2);

    // Confirm production HTML now serves sanitized AI draft v2 (with <script> stripped)
    const prodV2 = await api(
      srv.baseUrl,
      "GET",
      `/v1/sites/${site.id}/pages/${page.id}/export?format=html`,
      { token: writeToken },
    );
    assert.match(prodV2.body, /AI Draft Proposal/);
    assert.match(prodV2.body, /<p>Draft copy<\/p>/);
    assert.doesNotMatch(prodV2.body, /<script/i);

    // Verify immutable MCP audit log recorded both denied and allowed invocations
    const auditRes = await api(srv.baseUrl, "GET", "/v1/mcp/audit", { token: writeToken });
    assert.equal(auditRes.status, 200);
    const statuses = auditRes.body.entries.map((e) => e.status);
    assert.ok(statuses.includes("DENIED"));
    assert.ok(statuses.includes("ALLOWED"));
    assert.ok(auditRes.body.entries.length >= 9);
  } finally {
    await srv.close();
  }
});
