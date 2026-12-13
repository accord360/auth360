// Build both maintained production UIs before running. Uses disposable mock APIs, no database.
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("../", import.meta.url)).replace(/\/$/, "");
const { chromium, expect } = createRequire(root + "/package.json")("@playwright/test");
const load = createRequire(import.meta.url);
const en = load(root + "/packages/auth360-ui-localization/src/en.json"),
  hi = load(root + "/packages/auth360-ui-localization/src/hi.json");
(async () => {
  const workspace = {
    id: "816da5da-72b7-498c-abcd-f1785106934b",
    name: "Fixture personal",
    kind: "personal",
    role: "owner",
  };
  const interaction = "c7dbed32-a2b0-4e78-8b3b-fd5fc7de553c";
  let wideConsent = false;
  let customerOrigin;
  let handoffConsumed = false;
  let handoffFixture = false;
  let creationScenario = null;
  let createdServer = null;
  let creationRequests = [];
  let backend = "compose";
  let observedAt = "2026-12-09T00:30:00Z";
  const api = createServer(async (req, res) => {
    res.setHeader("Content-Type", "application/json");
    let data = {};
    if (req.method === "POST" && req.url.endsWith("/deployments")) {
      let raw = "";
      for await (const chunk of req) raw += chunk;
      const body = JSON.parse(raw);
      creationRequests.push(body);
      if (creationScenario === "stale") {
        res.statusCode = 429;
        data = { error: "entitlement_limit_reached" };
      } else if (creationScenario === "conflict") {
        res.statusCode = 409;
        data = { error: "conflict" };
      } else {
        createdServer = {
          id: interaction,
          name: body.name,
          status: "ready",
          product: "customer-identity",
          backend,
          ui_origin: customerOrigin,
          ui_base_path: "",
          stage: "ready",
          desired_state: "running",
          revision: 1,
          observed_at: observedAt,
          created_at: observedAt,
        };
        res.statusCode =
          creationScenario === "uncertain" && creationRequests.length === 1 ? 503 : 202;
        data = res.statusCode === 202 ? { id: interaction } : { error: "unavailable" };
      }
    } else if (req.url === "/v1/me") data = { workspaces: [workspace], next_cursor: null };
    else if (req.url.endsWith("/entitlements"))
      data = {
        plan: "free",
        eligible_products: ["customer-identity"],
        scope: "sponsoring_account",
        used: createdServer || (creationScenario === "stale" && creationRequests.length) ? 1 : 0,
        limit: 1,
        remaining:
          createdServer || (creationScenario === "stale" && creationRequests.length) ? 0 : 1,
        over_limit: false,
        policy_revision: 1,
        can_create: !(createdServer || (creationScenario === "stale" && creationRequests.length)),
        is_sponsor: true,
        reason:
          createdServer || (creationScenario === "stale" && creationRequests.length)
            ? "entitlement_limit_reached"
            : null,
        observed_at: observedAt,
      };
    else if (req.url.endsWith("/provisioning-context"))
      data = { backend, presentation: backend === "compose" ? "local_developer" : "managed" };
    else if (req.url.endsWith("/handoff")) {
      res.statusCode = handoffConsumed ? 409 : 200;
      data = handoffConsumed ? {} : { password: "browser-handoff-canary" };
      handoffConsumed = true;
    } else if (req.url.endsWith("/deployments"))
      data = {
        items: createdServer
          ? [createdServer]
          : handoffFixture
            ? [
                {
                  id: interaction,
                  product: "customer-identity",
                  ui_origin: customerOrigin,
                  ui_base_path: "",
                },
              ]
            : [],
        next_cursor: null,
      };
    else if (req.url === "/v1/admin/auth/recovery") data = { accepted: true };
    else if (req.url.startsWith("/v1/workspaces/")) data = workspace;
    else if (req.url.endsWith("/me/passkeys"))
      data = {
        items: [
          {
            id: interaction,
            revision: 1,
            name: "Fixture passkey",
            backup_eligible: false,
            backed_up: false,
            last_used_at_seconds: Date.parse(observedAt) / 1000,
          },
        ],
      };
    else if (req.url === "/v1/admin/me")
      data = {
        deployment_owner: true,
        must_rotate_credential: false,
        grants: [],
        display_name: "Fixture admin",
      };
    else if (req.url === "/v1/admin/identity-directories?limit=25")
      data = { items: [], next_cursor: null };
    else if (req.url.endsWith("/authentication")) data = { status: "ready" };
    else if (req.url.includes("/interactions/"))
      data = {
        client_name: "Fixture application",
        redirect_uri: "https://example.test/callback",
        scopes: ["openid"],
        authenticated: false,
        delegation: wideConsent
          ? {
              is_agent: true,
              name: "Fixture agent",
              service: "Calendar",
              connector_id: workspace.id,
              authorization_duration_seconds: 600,
              retains_connection: true,
              provider_scopes: ["openid"],
              connections: [],
            }
          : null,
      };
    else if (req.url.endsWith("/connections")) data = { items: [], next_cursor: null };
    else if (req.url.endsWith("/me"))
      data = {
        id: workspace.id,
        display_name: "Fixture customer",
        identifier: "customer@example.test",
        revision: 1,
      };
    else
      data = {
        name: "Auth360 platform",
        signup_policy: "open",
        passwords_allowed: true,
        passkeys_allowed: true,
        passkey_required: false,
        providers: [],
      };
    res.end(JSON.stringify(data));
  });
  await new Promise((r) => api.listen(0, "127.0.0.1", r));
  const apiUrl = `http://127.0.0.1:${api.address().port}`;
  const children = [],
    logs = [],
    outputs = [];
  let browser;
  async function launch(app, env) {
    const reserve = createServer();
    await new Promise((r) => reserve.listen(0, "127.0.0.1", r));
    const port = reserve.address().port;
    await new Promise((r) => reserve.close(r));
    const origin = `http://127.0.0.1:${port}`;
    const log = fs.openSync(join(tmpdir(), "auth360-hindi-browser-" + app + ".log"), "w");
    logs.push(log);
    let entry = ".output/server/index.mjs";
    if (app === "customer-identity-ui") {
      const { materialize } = await import(
        root + "/apps/customer-identity-ui/scripts/runtime-base.mjs"
      );
      const output = await materialize(root + "/apps/customer-identity-ui/.output");
      outputs.push(output);
      entry = output + "/server/index.mjs";
      env = (() => {
        const values = env(origin);
        return () => ({ ...values, CUSTOMER_UI_ASSET_ROOT: output + "/public" });
      })();
    }
    const child = spawn("node", [entry], {
      cwd: root + "/apps/" + app,
      env: { ...process.env, PORT: String(port), HOST: "127.0.0.1", ...env(origin) },
      stdio: ["ignore", log, log],
    });
    children.push(child);
    for (let i = 0; i < 100; i++) {
      try {
        const page = await fetch(origin);
        if (page.ok && (await page.text()).includes("a360-product-landing")) return origin;
        throw new Error("Landing unavailable");
      } catch {}
      await new Promise((r) => setTimeout(r, 100));
    }
    throw Error("startup " + app);
  }
  try {
    const platform = await launch("auth360-ui", (origin) => ({
      AUTH360_PLATFORM_UI_ENVIRONMENT: "local",
      AUTH360_PLATFORM_UI_ORIGIN: origin,
      AUTH360_PLATFORM_API_URL: apiUrl,
      AUTH360_PLATFORM_BFF_KEYS: Buffer.alloc(32, 1).toString("base64url"),
    }));
    const customer = await launch("customer-identity-ui", (origin) => ({
      CUSTOMER_UI_ENVIRONMENT: "local",
      CUSTOMER_UI_PUBLIC_ORIGIN: origin,
      API_URL: apiUrl,
      CUSTOMER_UI_SESSION_KEYS: Buffer.alloc(32, 1).toString("base64url"),
    }));
    customerOrigin = customer;
    function fixtureSession(purpose) {
      const key = Buffer.alloc(32, 1),
        iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(Buffer.from(`customer-ui:v1:${customer}:${purpose}`));
      const body = Buffer.concat([
        cipher.update(
          JSON.stringify({
            exp: Math.floor(Date.now() / 1000) + 600,
            value: { token: "fixture-session", csrf: "fixture-csrf" },
          }),
        ),
        cipher.final(),
      ]);
      return [
        "v1",
        createHash("sha256").update(key).digest("hex").slice(0, 12),
        iv.toString("base64url"),
        body.toString("base64url"),
        cipher.getAuthTag().toString("base64url"),
      ].join(".");
    }
    browser = await chromium.launch({ headless: true });
    let count = 0;
    for (const width of [320, 1280]) {
      for (const timezoneId of ["Asia/Kolkata", "Pacific/Honolulu"]) {
        for (const locale of ["en", "hi"]) {
          const dict = locale === "hi" ? hi : en;
          const context = await browser.newContext({
            locale: locale === "hi" ? "hi-IN" : "en-US",
            timezoneId,
            viewport: { width, height: 844 },
          });
          await context.addCookies([
            { name: "auth360_platform_session", value: "fixture-session", url: platform },
            {
              name: "customer_ui_admin",
              value: fixtureSession("customer_ui_admin"),
              url: customer,
            },
            {
              name: `customer_ui_${workspace.id}`,
              value: fixtureSession(`customer_ui_${workspace.id}`),
              url: customer,
            },
          ]);
          const page = await context.newPage();
          const errors = [];
          page.on("pageerror", (e) => errors.push(e.message));
          for (const [url, key] of [
            [platform + "/", "identityForEvery"],
            [platform + "/workspaces", "yourWorkspaces"],
            [platform + `/workspaces/${workspace.id}/new`, "createACustomerIdentityServer"],
            [customer + "/admin/login", "administratorSignIn"],
            [customer + "/admin/identity-directories", null],
            [customer + `/identity-directories/${workspace.id}/account`, null],
            [customer + `/identity-directories/${workspace.id}/login`, "signIn"],
            [customer + `/identity-directories/${workspace.id}/signup`, "createAnAccount"],
            [customer + `/identity-directories/${workspace.id}/recovery`, "recoverYourAccount"],
            [customer + `/identity-directories/${workspace.id}/verification-resend`, null],
            [customer + `/identity-directories/${workspace.id}/activation`, "linkUnavailable"],
            [customer + `/identity-directories/${workspace.id}/verification`, "linkUnavailable"],
            [customer + `/identity-directories/${workspace.id}/invitation`, "linkUnavailable"],
            [customer + `/identity-directories/${workspace.id}/passkeys/login`, null],
            [customer + `/identity-directories/${workspace.id}/passkeys/recovery`, null],
            [customer + `/identity-directories/${workspace.id}/passkeys/manage`, "yourPasskeys"],
          ]) {
            console.log(locale, timezoneId, url);
            await page.goto(url);
            await expect(page.locator("html")).toHaveAttribute("lang", locale);
            if (key) await expect(page.locator("body")).toContainText(dict[key]);
            await expect(page.locator("body")).not.toContainText("Message unavailable");
            await expect(page.locator("body")).not.toContainText("@auth360-text:");
            if (url.endsWith("/new") || url.endsWith("/passkeys/manage")) {
              const expected = new Intl.DateTimeFormat(locale, {
                dateStyle: "medium",
                timeStyle: "long",
                timeZone: timezoneId,
              }).format(new Date("2026-12-09T00:30:00Z"));
              await expect(page.locator("time")).toHaveText(expected);
            }
            if (url.endsWith("/passkeys/manage")) {
              const raw = await (await context.request.get(url)).text();
              expect(raw).toContain(dict["instant.pending"]);
              expect(raw).not.toContain('type="module"');
              expect(raw).not.toContain("fixture-session");
            }
            const selector = page.locator('select[name="locale"]');
            await expect(selector).toHaveCount(1);
            await expect(page.locator('header select[name="locale"]')).toHaveCount(1);
            await expect(page.locator('[data-slot="native-select-icon"]')).toHaveCount(1);
            await expect(selector).toHaveCSS("appearance", "none");
            await expect(selector).toHaveCSS("padding-right", "36px");
            const arrow = page.locator('[data-slot="native-select-icon"]');
            await expect(arrow).toHaveCSS("right", "12px");
            const selectBox = await selector.boundingBox(),
              arrowBox = await arrow.boundingBox();
            if (await page.locator(".a360-header-actions").count()) {
              expect(selectBox.width).toBeGreaterThanOrEqual(96);
              expect(arrowBox.x).toBeGreaterThan(selectBox.x + 50);
              await expect(page.locator(".a360-header-system button")).toBeVisible();
            }
            expect(
              Math.abs(selectBox.y + selectBox.height / 2 - arrowBox.y - arrowBox.height / 2),
            ).toBeLessThanOrEqual(1);
            await expect(
              page.getByRole("button", { name: dict["locale.change"], exact: true }),
            ).toHaveCount(0);
            const overflow = await page.evaluate(() => document.documentElement.scrollWidth);
            if (overflow > width)
              console.log(
                "overflow",
                await page.locator("body *").evaluateAll((nodes) =>
                  nodes
                    .map((n) => ({
                      tag: n.tagName,
                      class: n.className?.baseVal ?? n.className,
                      x: n.getBoundingClientRect().x,
                      width: n.getBoundingClientRect().width,
                    }))
                    .filter((n) => n.x + n.width > innerWidth + 1)
                    .slice(0, 20),
                ),
              );
            expect(overflow).toBeLessThanOrEqual(width);
            const originalPath = new URL(page.url()).pathname;
            await selector.selectOption(locale === "en" ? "hi" : "en");
            await expect(page.locator("html")).toHaveAttribute(
              "lang",
              locale === "en" ? "hi" : "en",
            );
            expect(new URL(page.url()).pathname).toBe(originalPath);
            await selector.selectOption(locale);
            await expect(page.locator("html")).toHaveAttribute("lang", locale);
            count++;
          }
          // Both consent widths use the same native document and header control.
          for (const wide of [false, true]) {
            wideConsent = wide;
            await page.goto(
              customer +
                `/authorize?identity_directory_id=${workspace.id}&interaction=${interaction}.fixture.binding`,
            );
            await expect(page.locator("html")).toHaveAttribute("lang", locale);
            await expect(page.locator('header select[name="locale"]')).toHaveCount(1);
            const consentPath = new URL(page.url()).pathname;
            await page.locator('select[name="locale"]').selectOption(locale === "en" ? "hi" : "en");
            await expect(page.locator("html")).toHaveAttribute(
              "lang",
              locale === "en" ? "hi" : "en",
            );
            expect(new URL(page.url()).pathname).toBe(consentPath);
            await page.locator('select[name="locale"]').selectOption(locale);
            await expect(page.locator("html")).toHaveAttribute("lang", locale);
            expect(
              await page.evaluate(() => document.documentElement.scrollWidth),
            ).toBeLessThanOrEqual(width);
            count++;
          }
          console.log("preference", locale);
          // Native same-origin preference POST must persist and survive a reload.
          await page.locator("select[name=locale]").selectOption(locale === "en" ? "hi" : "en");
          await expect(page.locator("html")).toHaveAttribute("lang", locale === "en" ? "hi" : "en");
          await page.reload();
          await expect(page.locator("html")).toHaveAttribute("lang", locale === "en" ? "hi" : "en");
          expect(errors).toEqual([]);
          await context.close();
        }
      }
    }
    // Guided creation uses production BFF functions against deterministic API contracts.
    const guided = await browser.newContext({
      viewport: { width: 320, height: 844 },
      reducedMotion: "reduce",
    });
    await guided.addCookies([
      { name: "auth360_platform_session", value: "fixture-session", url: platform },
    ]);
    const setup = await guided.newPage();
    const creationPath = `/workspaces/${workspace.id}/new`;
    for (const [scenario, locale] of [
      ["success", "en"],
      ["uncertain", "en"],
      ["stale", "en"],
      ["conflict", "hi"],
    ]) {
      creationScenario = scenario;
      createdServer = null;
      creationRequests = [];
      backend = "kubernetes";
      await guided.addCookies([{ name: "auth360_locale", value: locale, url: platform }]);
      await setup.goto(platform + creationPath);
      const dict = locale === "hi" ? hi : en;
      await expect(setup.locator("body")).toContainText(
        dict.managedCustomerIdentityServerStoppingOrRetiringIt,
      );
      await expect(setup.locator("main")).not.toContainText("docker compose");
      await setup.getByRole("button", { name: dict.reviewServer, exact: true }).click();
      await expect(setup.locator("#deployment-name")).toBeFocused();
      await setup.locator("#deployment-name").fill("Browser first server");
      await setup.keyboard.press("Tab");
      await expect(setup.locator("#administrator-email")).toBeFocused();
      await setup.locator("#administrator-email").fill("operator@example.test");
      await setup.getByRole("button", { name: dict.reviewServer, exact: true }).click();
      await expect(
        setup.getByRole("button", { name: dict.editDetails, exact: true }),
      ).toBeVisible();
      await setup.getByRole("button", { name: dict.editDetails, exact: true }).click();
      await expect(setup.locator("#deployment-name")).toHaveValue("Browser first server");
      await setup.getByRole("button", { name: dict.reviewServer, exact: true }).click();
      await setup.getByRole("button", { name: dict.createServer, exact: true }).click();
      if (scenario === "uncertain") {
        await expect(
          setup.getByRole("button", { name: dict.resumeSameRequest, exact: true }),
        ).toBeVisible();
        const prior = await setup.evaluate(
          (key) => sessionStorage.getItem(key),
          `auth360:create:${workspace.id}`,
        );
        await setup.reload();
        await expect(
          setup.getByRole("button", { name: dict.resumeSameRequest, exact: true }),
        ).toBeEnabled();
        expect(
          await setup.evaluate(
            (key) => sessionStorage.getItem(key),
            `auth360:create:${workspace.id}`,
          ),
        ).toBe(prior);
        await expect(
          setup.getByRole("button", { name: dict.editDetails, exact: true }),
        ).toHaveCount(0);
        await setup.getByRole("button", { name: dict.resumeSameRequest, exact: true }).click();
        await expect.poll(() => creationRequests.length).toBe(2);
        expect(creationRequests[0]).toEqual(creationRequests[1]);
      }
      if (scenario === "success" || scenario === "uncertain") {
        await expect(setup).toHaveURL(
          platform + `/workspaces/${workspace.id}#server-${interaction}`,
        );
        await expect(setup.locator(`#server-${interaction}`)).toBeVisible();
        await expect(
          setup.getByRole("link", { name: dict.openCustomerIdentityConsole, exact: true }).last(),
        ).toHaveAttribute("href", customer + "/admin/identity-directories");
        expect(
          await setup.evaluate(
            (key) => sessionStorage.getItem(key),
            `auth360:create:${workspace.id}`,
          ),
        ).toBeNull();
      } else if (scenario === "stale") {
        await expect(setup.getByRole("alert")).toContainText(
          dict.sponsoringAccountHasReachedItsRetainedServerAllowance,
        );
        await expect(
          setup.getByRole("button", { name: dict.createServer, exact: true }),
        ).toBeDisabled();
        await setup.getByRole("button", { name: dict.editDetails, exact: true }).click();
        await expect(setup.locator("#deployment-name")).toHaveValue("Browser first server");
        expect(createdServer).toBeNull();
      } else {
        await expect(setup.getByRole("alert")).toContainText(
          dict.requestChangedAfterSubmissionStartNewRequest,
        );
        expect(
          await setup.evaluate(
            (key) => sessionStorage.getItem(key),
            `auth360:create:${workspace.id}`,
          ),
        ).not.toBeNull();
        await expect(
          setup.getByRole("button", { name: dict.editDetails, exact: true }),
        ).toHaveCount(0);
      }
      if (scenario === "conflict") {
        await setup
          .getByRole("button", { name: dict.startNewCreationRequest, exact: true })
          .click();
        expect(
          await setup.evaluate(
            (key) => sessionStorage.getItem(key),
            `auth360:create:${workspace.id}`,
          ),
        ).toBeNull();
        expect(creationRequests.length).toBe(1);
        await setup.locator("#deployment-name").fill("Explicitly changed server");
        await setup.getByRole("button", { name: dict.reviewServer, exact: true }).click();
        creationScenario = "success";
        await setup.getByRole("button", { name: dict.createServer, exact: true }).click();
        await expect(setup).toHaveURL(
          platform + `/workspaces/${workspace.id}#server-${interaction}`,
        );
        expect(creationRequests.length).toBe(2);
        expect(creationRequests[0].idempotency_key).not.toBe(creationRequests[1].idempotency_key);
        expect(creationRequests[1].name).toBe("Explicitly changed server");
      }
      await setup.evaluate(
        (key) => sessionStorage.removeItem(key),
        `auth360:create:${workspace.id}`,
      );
    }
    creationScenario = null;
    createdServer = null;
    backend = "compose";
    // Real browsers resolve pseudo locales independently, including SSR and DST.
    for (const locale of ["en", "en-XA"]) {
      const local = await browser.newContext({
        timezoneId: "America/New_York",
        viewport: { width: 320, height: 844 },
      });
      await local.addCookies([
        { name: "auth360_platform_session", value: "fixture-session", url: platform },
        { name: "auth360_locale", value: locale, url: platform },
      ]);
      const clock = await local.newPage();
      for (const instant of ["2026-03-08T06:59:00Z", "2026-03-08T07:01:00Z"]) {
        observedAt = instant;
        const response = await local.request.get(platform + creationPath);
        const html = await response.text();
        const pending = html.match(/<time[^>]*data-viewer-instant[^>]*>(.*?)<\/time>/)?.[1];
        expect(pending).toBe(locale === "en" ? en["instant.pending"] : "⟦Löcál tïmë pëndïng⟧");
        expect(html).not.toContain("1:59:00 AM EST");
        expect(html).not.toContain("3:01:00 AM EDT");
        await clock.goto(platform + creationPath);
        const expected = new Intl.DateTimeFormat("en", {
          dateStyle: "medium",
          timeStyle: "long",
          timeZone: "America/New_York",
        }).format(new Date(instant));
        await expect(clock.locator("time")).toHaveText(expected);
        await expect(clock.locator("html")).toHaveAttribute("lang", locale);
        if (locale === "en-XA") await expect(clock.locator("body")).toContainText("⟦");
        expect(
          await clock.evaluate(() => document.documentElement.scrollWidth),
        ).toBeLessThanOrEqual(320);
      }
      await local.close();
    }
    observedAt = "2026-12-09T00:30:00Z";
    const concurrent = await Promise.all(
      ["en", "en-XA"].map((locale) =>
        guided.request
          .get(platform + creationPath, {
            headers: {
              cookie: `auth360_locale=${locale}; auth360_platform_session=fixture-session`,
            },
          })
          .then((response) => response.text()),
      ),
    );
    expect(concurrent[0]).toMatch(/<html[^>]*lang="en"/);
    expect(concurrent[0]).toContain(">Server name</label>");
    expect(concurrent[1]).toMatch(/<html[^>]*lang="en-XA"/);
    expect(concurrent[1]).toContain(">⟦Sërvër námë⟧</label>");
    await guided.close();
    const native = await browser.newContext({
      javaScriptEnabled: false,
      viewport: { width: 320, height: 844 },
    });
    const fallback = await native.newPage();
    for (const url of [
      platform + "/",
      customer + "/admin/login",
      customer + `/identity-directories/${workspace.id}/signup`,
    ]) {
      await native.clearCookies();
      await fallback.goto(url);
      await fallback.locator('select[name="locale"]').selectOption("hi");
      await fallback.getByRole("button", { name: en["locale.change"], exact: true }).click();
      await expect(fallback.locator("html")).toHaveAttribute("lang", "hi");
      await fallback.reload();
      await expect(fallback.locator("html")).toHaveAttribute("lang", "hi");
      expect(
        await fallback.evaluate(() => document.documentElement.scrollWidth),
      ).toBeLessThanOrEqual(320);
    }
    // Exercise the real native handoff document and independent administrator
    // forms with JavaScript disabled; the disposable API never sends email.
    await native.clearCookies();
    handoffFixture = true;
    const handoff = `/workspaces/${workspace.id}/deployments/${interaction}/handoff`;
    async function openHandoff() {
      await fallback.goto(platform + "/");
      await fallback.evaluate((path) => {
        const form = document.createElement("form");
        form.method = "post";
        form.action = path;
        document.body.appendChild(form);
        form.submit();
      }, handoff);
      await fallback.waitForURL(platform + handoff);
    }
    for (const locale of ["en", "hi"]) {
      const dict = locale === "en" ? en : hi;
      await native.addCookies([{ name: "auth360_locale", value: locale, url: platform }]);
      await openHandoff();
      await expect(
        fallback.getByRole("heading", {
          name: locale === "en" ? en.initialAdministratorPassword : hi.initialPasswordUnavailable,
          exact: true,
        }),
      ).toBeVisible();
      await expect(
        fallback.getByRole("link", {
          name: (locale === "en" ? en : hi).handoffAdministratorSignIn,
          exact: true,
        }),
      ).toHaveAttribute("href", customer + "/admin/login");
      await fallback
        .getByRole("link", { name: dict.handoffAdministratorSignIn, exact: true })
        .click();
      await fallback.waitForURL(customer + "/admin/login");
      await expect(
        fallback.locator('form[action="/admin/login"] input[name="password"]'),
      ).toBeVisible();
      await openHandoff();
      await expect(
        fallback.getByRole("heading", { name: dict.initialPasswordUnavailable, exact: true }),
      ).toBeVisible();
      await expect(fallback.locator("body")).not.toContainText("browser-handoff-canary");
      await fallback
        .getByRole("link", {
          name: (locale === "en" ? en : hi).recoverAdministratorAccess,
          exact: true,
        })
        .click();
      await fallback.waitForURL(customer + "/admin/recovery");
      await expect(
        fallback.locator('form[action="/admin/recovery"] input[name="identifier"]'),
      ).toBeVisible();
      await fallback.locator('input[name="identifier"]').fill("fixture-owner@example.test");
      await fallback.locator('form[action="/admin/recovery"] button[type="submit"]').click();
      await expect(
        fallback.getByRole("heading", { name: dict.requestCompleted, exact: true }),
      ).toBeVisible();
      await expect(
        fallback.getByText(dict.administratorRecoveryOperatorFallback, { exact: true }),
      ).toBeVisible();
      await fallback.getByRole("link", { name: dict.returnToSignIn, exact: true }).click();
      await fallback.waitForURL(customer + "/admin/login");
    }
    await native.close();
    console.log(
      JSON.stringify({
        routeRenders: count,
        locales: ["en", "hi"],
        timezones: ["Asia/Kolkata", "Pacific/Honolulu"],
        guidedCreationCases: 4,
        dstBrowserCases: 4,
        preferencePersistence: true,
        hydrationErrors: 0,
      }),
    );
  } finally {
    if (browser) await browser.close();
    for (const c of children) c.kill("SIGTERM");
    await Promise.all(
      children.map((c) =>
        c.exitCode !== null ? Promise.resolve() : new Promise((r) => c.on("exit", r)),
      ),
    );
    await new Promise((r) => api.close(r));
    for (const fd of logs) fs.closeSync(fd);
    for (const output of outputs) fs.rmSync(output, { recursive: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
