import { afterEach, describe, expect, it, vi } from "vitest";
import { documentFor } from "../features/hosted/document";
import { nativeRoute } from "./hosted.server";
import { secureRequest } from "./security/request.server";
import { passkeyRoute } from "./passkeys.server";
import { seal } from "./security/cookies.server";
import { withLocale } from "@auth360/ui-localization/server";
import { msg } from "@auth360/ui-localization";
import { createHash } from "node:crypto";

vi.mock("../styles/app.css?url", () => ({ default: "/assets/customer.css" }));

const directory = "816da5da-72b7-498c-abcd-f1785106934b";
const config = {
  apiUrl: "http://api:3002",
  origin: "http://localhost:3112",
  local: true,
  keys: [Buffer.alloc(32, 1)],
};
const customer = `/identity-directories/${directory}`;
const defaults = {
  name: "Auth360 platform",
  signup_policy: "open",
  passwords_allowed: true,
  passkeys_allowed: true,
  passkey_required: false,
  providers: [],
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

function options(overrides: Partial<typeof defaults> = {}) {
  return vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(JSON.stringify({ ...defaults, ...overrides }), {
          headers: { "content-type": "application/json" },
        }),
    ),
  );
}

async function page(path: string) {
  const response = (await nativeRoute(new Request(config.origin + path), config))!;
  return { response, html: await response.text() };
}

function expectCustomerNavigation(html: string) {
  expect(html).not.toMatch(/<a\b[^>]*href="\/"/);
  expect(html).not.toMatch(/(?:href|action)="(?:https?:\/\/[^/"]+)?\/admin(?:\/|")/);
  expect(html).not.toContain("Administrator sign in");
  expect(html).not.toContain("Your account belongs to this identity directory");
}

describe("hosted document audience", () => {
  it.each(["ordinary", "consent", "navigation"])(
    "keeps %s customer branding non-interactive with a meaningful title",
    async (kind) => {
      const render = documentFor({ audience: "customer", productName: "Auth360 platform" });
      const html = await render(
        "Sign in to Auth360 platform",
        <p>Continue with your account.</p>,
        200,
        kind === "consent",
        false,
        kind === "navigation",
      ).text();
      expect(html).toContain("<title>Sign in to Auth360 platform</title>");
      expect(html).not.toContain("Customer Identity");
      expect(html).not.toMatch(/<a\b/);
      expect(html.match(/<button\b/g)).toHaveLength(kind === "ordinary" ? 3 : 1);
      if (kind === "ordinary") {
        expect(html).toContain("a360-header-actions");
        expect(html).toContain('aria-label="Use system appearance"');
        expect(html).toContain('role="switch"');
      }
      expect(html).toContain("Change language");
      expect(html.match(/data-slot="language-switcher"/g)).toHaveLength(1);
      expect(html).toMatch(/<header[^>]*>[\s\S]*data-slot="language-switcher"[\s\S]*?<\/header>/);
      expect(html).toMatch(/<noscript>[\s\S]*Change language[\s\S]*?<\/noscript>/);
      expect(html).not.toContain('tabindex="0"');
      expectCustomerNavigation(html);
    },
  );

  it("keeps administrator identity distinct and uses neutral customer fallbacks", async () => {
    const administrator = await documentFor({ audience: "administrator" })(
      "Administrator sign in",
      <p>Manage this deployment.</p>,
    ).text();
    expect(administrator).toContain("<title>Administrator sign in · Customer Identity</title>");
    const customerHtml = await documentFor({ audience: "customer", productName: "  " })(
      "Sign in to your account",
      <p>Sign in.</p>,
    ).text();
    expect(customerHtml).toContain("<title>Sign in to your account</title>");
    expect(customerHtml).not.toContain("Customer Identity");
    expectCustomerNavigation(customerHtml);
  });

  it("escapes unusual product names while retaining their complete customer context", async () => {
    const productName = `<script>alert('brand-canary')</script>${"long-name".repeat(30)}`;
    const html = await documentFor({ audience: "customer", productName })(
      "Recover your account",
      <p>Check your inbox.</p>,
    ).text();
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("long-name".repeat(30));
    expect(html).not.toContain("<script>alert");
    expect(html).not.toMatch(/<a\b/);
    expect(html).toContain("[overflow-wrap:anywhere]");
  });
});

describe("native customer forms", () => {
  it.each(["en", "hi"] as const)("localizes signup field overrides in %s", async (locale) => {
    options();
    const request = new Request(config.origin + customer + "/signup", {
      headers: { cookie: `auth360_locale=${locale}` },
    });
    const response = (await withLocale(request, () => nativeRoute(request, config)))!;
    const html = await response.text();
    for (const key of [
      "displayName",
      "nameShownOnYourProfile",
      "emailAddress",
      "useEmailAddressYouCanAccessToVerify",
      "password",
      "chooseStrongUniquePasswordForAccount",
    ]) {
      expect(html).toContain(msg(key, {}, locale));
    }
  });

  it.each(["en", "hi"] as const)(
    "localizes native sign-in copy and required feedback in %s",
    async (locale) => {
      options();
      const request = new Request(`${config.origin}${customer}/login`, {
        headers: { cookie: `auth360_locale=${locale}` },
      });
      const response = (await withLocale(request, () =>
        nativeRoute(request, { ...config, platformAuthentication: true }),
      ))!;
      const html = await response.text();
      expect(html).toContain(msg("emailAddressOrUsername", {}, locale));
      expect(html).toContain(msg("useEmailAddressOrUsernameForYourAccount", {}, locale));
      expect(html).toContain(msg("inlineAuth360Platform", {}, locale));
      expect(html).toContain(
        `data-required-message="${msg("pleaseCompleteThisField", {}, locale)}"`,
      );
      expect(html).toContain('aria-describedby="identifier-help identifier-required-error"');
      expect(html).toContain('data-locale-auto-submit=""');
      expect(html).toMatch(/<input[^>]*required=""[^>]*name="identifier"/);
      expect(html).not.toMatch(/<script[^>]*src=/);
      for (const [, script] of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
        expect(response.headers.get("Content-Security-Policy")).toContain(
          `'sha256-${createHash("sha256").update(script).digest("base64")}'`,
        );
      }
    },
  );

  it.each([
    { platformAuthentication: false, name: "Auth360 platform" },
    { platformAuthentication: true, name: "Tenant platform <custom>" },
    { platformAuthentication: true, name: "Customer Identity" },
  ])(
    "preserves configured directory names without translating tenant text: %j",
    async ({ platformAuthentication, name }) => {
      options({ name });
      const request = new Request(`${config.origin}${customer}/login`, {
        headers: { cookie: "auth360_locale=hi" },
      });
      const response = (await withLocale(request, () =>
        nativeRoute(request, { ...config, platformAuthentication }),
      ))!;
      const html = await response.text();
      expect(html).toContain(name.replaceAll("<", "&lt;").replaceAll(">", "&gt;"));
    },
  );

  it("uses a neutral passkey sign-in heading for whitespace-only display context", async () => {
    options({ name: "   " });
    const response = (await passkeyRoute(
      new Request(`${config.origin}${customer}/passkeys/login`),
      config,
    ))!;
    const html = await response.text();
    expect(response.status).toBe(200);
    expect(html).toContain("<title>Sign in with a passkey</title>");
    expect(html).not.toContain("Sign in to");
    expect(html).toContain("Email address or username");
    expectCustomerNavigation(html);
  });

  it("offers truthful sign-in inputs and ignores untrusted branding/destination query values", async () => {
    options();
    const { html } = await page(
      `${customer}/login?brand=attacker-name&return_to=%2Fadmin%2Flogin&brandHref=https%3A%2F%2Fevil.example.test`,
    );
    expect(html).toContain("<title>Sign in to Auth360 platform</title>");
    expect(html).toContain("Email address or username");
    expect(html).toMatch(/<input\b[^>]*type="text"[^>]*name="identifier"/);
    expect(html).toMatch(/<button\b[^>]*type="submit"[^>]*>Sign in<\/button>/);
    expect(html).toContain(`href="${customer}/signup"`);
    expect(html).toContain(`href="${customer}/recovery"`);
    expect(html).not.toContain("attacker-name");
    expect(html).not.toContain("evil.example.test");
    expectCustomerNavigation(html);
  });

  it("keeps email signup and recovery separate from the broader sign-in lookup", async () => {
    options();
    const signup = await page(`${customer}/signup`);
    expect(signup.html).toContain("Create your Auth360 platform account");
    expect(signup.html).toContain("Email address");
    expect(signup.html).not.toContain("Email address or username");
    expect(signup.html).toMatch(/<input\b[^>]*type="email"[^>]*name="identifier"/);
    expect(signup.html).toContain(">Create account</button>");
    const recovery = await page(`${customer}/recovery`);
    expect(recovery.html).toContain("<title>Recover your account · Auth360 platform</title>");
    expect(recovery.html).toContain("Email address");
    expectCustomerNavigation(signup.html);
    expectCustomerNavigation(recovery.html);
  });

  it("allows a non-email passkey sign-in lookup to reach the authoritative API", async () => {
    const browser = "presentation-browser-canary";
    const transport = vi.fn(async (request: Request) => {
      expect(new URL(request.url).pathname).toBe(`/v1${customer}/auth/passkeys/login/begin`);
      expect(await request.json()).toEqual({ identifier: "existing-username" });
      expect(request.headers.get("x-customer-browser")).toBe(browser);
      return new Response(
        JSON.stringify({
          ceremony_id: directory,
          public_options: { publicKey: { challenge: "public-challenge" } },
        }),
        { headers: { "content-type": "application/json" } },
      );
    });
    vi.stubGlobal("fetch", transport);
    const response = (await passkeyRoute(
      new Request(`${config.origin}${customer}/passkeys/login`, {
        method: "POST",
        headers: {
          cookie: `customer_ui_browser=${seal(config, "browser", browser, 3600)}`,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ _csrf: browser, identifier: "existing-username" }),
      }),
      config,
    ))!;
    expect(transport).toHaveBeenCalledOnce();
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).toContain("Verify your passkey");
    expect(html).toContain("public-challenge");
    expect(html).not.toContain("existing-username");
    expectCustomerNavigation(html);
  });

  it.each(["signup", "recovery"])("retains email validation for passkey %s", async (kind) => {
    const browser = "presentation-browser-canary";
    const transport = vi.fn();
    vi.stubGlobal("fetch", transport);
    const values: Record<string, string> =
      kind === "signup" ? { display_name: "New customer" } : { recovery_code: "saved-code-canary" };
    const request = new Request(`${config.origin}${customer}/passkeys/${kind}`, {
      method: "POST",
      headers: {
        cookie: `customer_ui_browser=${seal(config, "browser", browser, 3600)}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ _csrf: browser, identifier: "not-an-email", ...values }),
    });
    await expect(passkeyRoute(request, config)).rejects.toMatchObject({ status: 400 });
    expect(transport).not.toHaveBeenCalled();
  });

  it.each(["closed", "invite_only"])("does not offer signup for %s policy", async (policy) => {
    options({ signup_policy: policy });
    const login = await page(`${customer}/login`);
    expect(login.html).not.toContain(`href="${customer}/signup"`);
    const signup = await page(`${customer}/signup`);
    expect(signup.response.status).toBe(403);
    expect(signup.html).not.toContain('name="password"');
    expect(signup.html).toContain(`href="${customer}/login"`);
    expectCustomerNavigation(signup.html);
  });

  it.each(["activation", "verification", "invitation"])(
    "provides a safe customer restart for expired or absent %s proofs",
    async (kind) => {
      const { response, html } = await page(`${customer}/${kind}`);
      expect(response.status).toBe(400);
      expect(html).toContain("<title>Link unavailable</title>");
      expect(html).toContain(`href="${customer}/login"`);
      expect(html).not.toContain('name="token"');
      expectCustomerNavigation(html);
    },
  );

  it.each([
    { passwords_allowed: false, passkey_required: false },
    { passwords_allowed: true, passkey_required: true },
  ])("keeps password-recovery links consistent with method policy %j", async (policy) => {
    options(policy);
    const login = await page(`${customer}/login`);
    expect(login.html).not.toContain('name="password"');
    expect(login.html).not.toContain("Forgot password?");
    expect(login.html).toContain(`/passkeys/recovery`);
    const recovery = await page(`${customer}/recovery`);
    expect(recovery.response.status).toBe(403);
    expect(recovery.html).not.toContain('name="identifier"');
    expect(recovery.html).toContain(`/passkeys/recovery`);
    expectCustomerNavigation(recovery.html);
  });
});

describe("customer request failures", () => {
  it("retains administrator identity when a native administrator operation fails", async () => {
    vi.stubEnv("CUSTOMER_UI_ENVIRONMENT", "local");
    vi.stubEnv("CUSTOMER_UI_PUBLIC_ORIGIN", config.origin);
    vi.stubEnv("CUSTOMER_UI_BASE_PATH", "");
    vi.stubEnv("CUSTOMER_UI_SESSION_KEYS", Buffer.alloc(32, 1).toString("base64url"));
    vi.stubEnv("API_URL", config.apiUrl);
    const response = await secureRequest(
      new Request(
        `${config.origin}/native/provider_secret?identity_directory_id=${directory}&provider_id=${directory}`,
      ),
      () => new Response("Unexpected next handler", { status: 500 }),
    );
    expect(response.status).toBe(401);
    const html = await response.text();
    expect(html).toContain("<title>Unable to complete request · Customer Identity</title>");
    expect(html).toContain("Please sign in again.");
    expect(html).not.toContain("Sign-in is temporarily unavailable");
    expect(html).not.toContain("application's sign-in link");
  });

  it.each([404, 503])("renders a safe mounted customer error for API status %s", async (status) => {
    vi.stubEnv("CUSTOMER_UI_ENVIRONMENT", "local");
    vi.stubEnv("CUSTOMER_UI_PUBLIC_ORIGIN", config.origin);
    vi.stubEnv("CUSTOMER_UI_BASE_PATH", "/customer-identity/platform-auth");
    vi.stubEnv("CUSTOMER_UI_SESSION_KEYS", Buffer.alloc(32, 1).toString("base64url"));
    vi.stubEnv("API_URL", config.apiUrl);
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ error: "delivery_unavailable" }), {
            status,
            headers: { "content-type": "application/json" },
          }),
      ),
    );
    const response = await secureRequest(
      new Request(`${config.origin}/customer-identity/platform-auth${customer}/login`),
      () => new Response("Unexpected next handler", { status: 500 }),
    );
    const html = await response.text();
    expect(response.status).toBe(status);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    expect(html).toContain('role="alert"');
    expect(html).not.toContain("SMTP");
    expect(html).not.toContain("operator");
    expect(html).not.toContain("CUSTOMER_");
    expect(html).not.toContain("Customer Identity");
    expectCustomerNavigation(html);
  });
});

describe("administrator recovery continuation", () => {
  it("explains verified recovery before initial rotation and offline fallback", async () => {
    const { response, html } = await page("/admin/recovery");
    expect(response.status).toBe(200);
    expect(html).toContain("Recover administrator access");
    expect(html).toContain('action="/admin/recovery"');
    expect(html).toContain('name="identifier"');
    expect(html).toContain("initial password was never changed");
    expect(html).toContain("offline Customer Identity administrator recovery procedure");
    expect(html).toContain('href="/admin/login"');
    expect(html).not.toMatch(/<script[^>]*src=|__TSR|dehydrated/);
  });
  it("submits only the independent administrator recovery operation and keeps acknowledgment non-disclosing", async () => {
    const start = await page("/admin/recovery");
    const csrf = start.html.match(/name="_csrf" value="([^"]+)"/)![1];
    const fetch = vi.fn().mockResolvedValue(Response.json({ accepted: true }));
    vi.stubGlobal("fetch", fetch);
    const response = (await nativeRoute(
      new Request(config.origin + "/admin/recovery", {
        method: "POST",
        headers: { cookie: `customer_ui_browser=${seal(config, "browser", csrf, 3600)}` },
        body: new URLSearchParams({ _csrf: csrf, identifier: "owner@example.test" }),
      }),
      config,
    ))!;
    const html = await response.text();
    expect(fetch).toHaveBeenCalledTimes(1);
    const upstream = fetch.mock.calls[0][0] as Request;
    expect(upstream.url).toBe(config.apiUrl + "/v1/admin/auth/recovery");
    expect(upstream.headers.has("authorization")).toBe(false);
    expect(await upstream.json()).toEqual({ identifier: "owner@example.test" });
    expect(html).toContain("offline Customer Identity administrator recovery procedure");
    expect(html).not.toContain("owner@example.test");
    expect(response.headers.get("set-cookie") ?? "").not.toContain("customer_ui_admin");
  });
});

it("keeps the administrator recovery proof sealed and completes through the product API without a session", async () => {
  const path = "/admin/administrator_recovery";
  const token = "administrator-proof-canary";
  const received = (await nativeRoute(
    new Request(`${config.origin}${path}?token=${token}`),
    config,
  ))!;
  expect(received.status).toBe(303);
  expect(received.headers.get("location")).toBe(path);
  const cookies = received.headers
    .getSetCookie()
    .map((value) => value.split(";")[0])
    .join("; ");
  expect(cookies).not.toContain(token);
  const clean = (await nativeRoute(
    new Request(config.origin + path, { headers: { cookie: cookies } }),
    config,
  ))!;
  const html = await clean.text();
  expect(html).not.toContain(token);
  expect(html).not.toMatch(/__TSR|dehydrated/);
  const csrf = html.match(/name="_csrf" value="([^"]+)"/)![1];
  const fetch = vi.fn().mockResolvedValue(Response.json({ status: "completed" }));
  vi.stubGlobal("fetch", fetch);
  const response = (await nativeRoute(
    new Request(config.origin + path, {
      method: "POST",
      headers: { cookie: cookies },
      body: new URLSearchParams({
        _csrf: csrf,
        token: "untrusted-submitted-proof",
        new_password: "new administrator password",
      }),
    }),
    config,
  ))!;
  const upstream = fetch.mock.calls[0][0] as Request;
  expect(upstream.url).toBe(config.apiUrl + "/v1/admin/auth/recovery/complete");
  expect(await upstream.json()).toEqual({ token, new_password: "new administrator password" });
  expect(upstream.headers.has("authorization")).toBe(false);
  expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
  expect(await response.text()).not.toContain(token);
});
