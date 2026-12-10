import { test, expect, type APIRequestContext, type Page } from "@playwright/test";

const api = process.env.CUSTOMER_UI_TEST_API!;
const origin = process.env.CUSTOMER_UI_TEST_ORIGIN!;
const mount = process.env.CUSTOMER_UI_TEST_MOUNT ?? "";
const control = process.env.CUSTOMER_UI_TEST_CONTROL!;

async function customerNavigation(page: Page) {
  await expect(page.locator('a[href="/"], a[href="' + mount + '/"]')).toHaveCount(0);
  for (const href of await page
    .locator("a[href]")
    .evaluateAll((links) => links.map((link) => (link as HTMLAnchorElement).href))) {
    const destination = new URL(href);
    expect(destination.origin).toBe(origin);
    expect(destination.pathname).not.toMatch(/(?:^|\/)admin(?:\/|$)/);
    expect(destination.pathname.startsWith(mount + "/identity-directories/")).toBe(true);
  }
  await expect(page.getByRole("link", { name: "Customer Identity", exact: true })).toHaveCount(0);
  expect(await page.title()).not.toContain("Customer Identity");
  await expect(page.getByText("Your account belongs to this identity directory.")).toHaveCount(0);
}

async function mail(request: APIRequestContext, email: string, kind: string) {
  let link = "";
  await expect
    .poll(
      async () => {
        const links: string[] = await (
          await request.get(control + "/mail?recipient=" + encodeURIComponent(email))
        ).json();
        link = links.filter((value) => value.includes("/" + kind + "?")).at(-1) ?? "";
        return !!link;
      },
      { timeout: 15000 },
    )
    .toBe(true);
  return link;
}

test("customer hosted presentation keeps native account help and consent away from administration", async ({
  browser,
  request,
}) => {
  test.setTimeout(90000);
  await request.post(control + "/reset-attempts");
  let login = await request.post(api + "/v1/admin/auth/login", {
    data: { identifier: "owner@example.test", password: "fixture owner password" },
  });
  if (!login.ok()) {
    login = await request.post(api + "/v1/admin/auth/login", {
      data: { identifier: "owner@example.test", password: " correct café " },
    });
    expect(login.ok()).toBe(true);
    const initial = (await login.json()).access_token;
    expect(
      (
        await request.post(api + "/v1/admin/me/password", {
          headers: { Authorization: `Bearer ${initial}` },
          data: { current_password: " correct café ", new_password: "fixture owner password" },
        })
      ).ok(),
    ).toBe(true);
    login = await request.post(api + "/v1/admin/auth/login", {
      data: { identifier: "owner@example.test", password: "fixture owner password" },
    });
  }
  expect(login.ok()).toBe(true);
  const token = (await login.json()).access_token;
  const adminCall = async (path: string, data?: unknown, method = data ? "POST" : "GET") => {
    const response = await request.fetch(api + path, {
      method,
      headers: { Authorization: `Bearer ${token}` },
      data,
    });
    expect(response.ok(), `${method} ${path}: ${response.status()}`).toBe(true);
    return response.json();
  };
  const directory = (
    await adminCall("/v1/admin/identity-directories", {
      name: "Auth360 platform",
    })
  ).id;
  const adminBase = `/v1/admin/identity-directories/${directory}`;
  await adminCall(adminBase + "/settings", { expected_revision: 1, signup_policy: "open" }, "PUT");
  const base = origin + mount + `/identity-directories/${directory}`;
  const context = await browser.newContext({ viewport: { width: 320, height: 800 } });
  const page = await context.newPage();
  for (const mode of ["light", "dark"]) {
    for (const palette of ["emerald", "indigo", "amber", "slate"]) {
      await context.addCookies([
        { name: "auth360_appearance", value: `${mode}.${palette}`, url: origin },
      ]);
      const response = await page.goto(base + "/login?return_to=/admin/login&brand_href=/");
      expect(response?.headers()["cache-control"]).toContain("no-store");
      await expect(page).toHaveTitle("Sign in to Auth360 platform");
      await expect(
        page.getByRole("heading", { name: "Sign in to Auth360 platform", exact: true }),
      ).toBeVisible();
      await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
      await expect(page.locator("html")).toHaveAttribute("data-palette", palette);
      await expect(page.getByLabel("Email address or username", { exact: true })).toHaveAttribute(
        "type",
        "text",
      );
      await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible();
      await customerNavigation(page);
      if (palette === "emerald")
        await page.screenshot({
          path: test.info().outputPath(`customer-login-320-${mode}.png`),
          fullPage: true,
        });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
        320,
      );
    }
  }
  // A non-interactive brand must not precede the first input in keyboard order.
  await page.goto(base + "/login");
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Email address or username", { exact: true })).toBeFocused();
  expect(
    await page.getByLabel("Email address or username", { exact: true }).evaluate((element) => {
      const style = getComputedStyle(element);
      return (
        element.matches(":focus-visible") &&
        (style.boxShadow !== "none" || Number.parseFloat(style.outlineWidth) > 0)
      );
    }),
  ).toBe(true);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByLabel("Email address or username", { exact: true })).toBeFocused();
  // Enlarge actual text, preserving a 320 CSS pixel layout rather than zooming the screenshot.
  await page.route("**/*.css*", async (route) => {
    const response = await route.fetch();
    await route.fulfill({
      response,
      body: (await response.text()) + "\nhtml { font-size: 200% !important; }",
    });
  });
  await page.reload();
  await expect(page.locator("html")).toHaveCSS("font-size", "32px");
  await expect(page.getByRole("link", { name: "Create an account", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Forgot password?", exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
  await page.screenshot({
    path: test.info().outputPath("customer-login-320-text-200.png"),
    fullPage: true,
  });
  await context.close();

  const native = await browser.newContext({
    javaScriptEnabled: false,
    viewport: { width: 320, height: 800 },
  });
  const customer = await native.newPage();
  for (const kind of [
    "login",
    "signup",
    "recovery",
    "verification-resend",
    "activation",
    "verification",
    "invitation",
    "passkeys/login",
    "passkeys/recovery",
  ]) {
    await customer.goto(base + "/" + kind);
    await customerNavigation(customer);
    expect(await customer.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      320,
    );
  }
  const email = "hosted-presentation@example.test";
  const password = "hosted presentation fixture password";
  await customer.goto(base + "/signup");
  await customer.getByLabel("Display name", { exact: true }).fill("Hosted customer");
  await customer.getByLabel("Email address", { exact: true }).fill(email);
  await customer.getByLabel("Password", { exact: true }).fill(password);
  await customer.getByRole("button", { name: "Create account", exact: true }).click();
  await customerNavigation(customer);
  await customer.goto(await mail(request, email, "activation"));
  await expect(customer).not.toHaveURL(/token=/);
  await customer.getByRole("button", { name: "Continue", exact: true }).click();
  await customerNavigation(customer);
  await customer.goto(base + "/login");
  await customer.getByLabel("Email address or username", { exact: true }).fill(email);
  await customer.getByLabel("Password", { exact: true }).fill(password);
  await customer.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(customer).toHaveURL(base + "/account");
  await customer.goto(origin + mount + "/admin/account");
  await expect(customer).toHaveURL(/\/admin\/login$/);
  await expect(
    customer.getByRole("heading", { name: "Administrator sign in", exact: true }),
  ).toBeVisible();
  // Navigation separation supplements independent server-side administrator authority.
  const customerSession = await request.post(
    api + `/v1/identity-directories/${directory}/auth/login`,
    {
      data: { identifier: email, password },
    },
  );
  const customerToken = (await customerSession.json()).access_token;
  expect(
    (
      await request.get(api + "/v1/admin/identity-directories", {
        headers: { Authorization: `Bearer ${customerToken}` },
      })
    ).ok(),
  ).toBe(false);

  const key = await adminCall(adminBase + "/signing-keys", {});
  await adminCall(`${adminBase}/signing-keys/${key.id}/activate`, {
    expected_revision: key.revision,
  });
  const client = await adminCall(adminBase + "/clients", {
    name: "Hosted customer application",
    enabled: true,
    token_endpoint_auth_method: "none",
    authorization_code: true,
    refresh_token: false,
    client_credentials: false,
    require_pkce: true,
    require_dpop: false,
    redirect_uris: ["https://customer.example.test/callback"],
    post_logout_redirect_uris: [],
    oidc_scopes: ["openid", "email"],
    scope_ids: [],
  });
  const profileResponse = await request.get(api + `/v1/identity-directories/${directory}/me`, {
    headers: { Authorization: `Bearer ${customerToken}` },
  });
  const profile = await profileResponse.json();
  await adminCall(`${adminBase}/clients/${client.id}/users`, { subject_id: profile.id });
  const authorize = new URL(api + `/directories/${directory}/oauth/authorize`);
  for (const [key, value] of Object.entries({
    response_type: "code",
    client_id: client.id,
    redirect_uri: "https://customer.example.test/callback",
    scope: "openid email",
    state: "hosted-presentation-state",
    nonce: "hosted-presentation-nonce",
    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    code_challenge_method: "S256",
  }))
    authorize.searchParams.set(key, value);
  await customer.goto(authorize.href);
  if (customer.url().endsWith("/login")) {
    await customer.getByLabel("Email address or username", { exact: true }).fill(email);
    await customer.getByLabel("Password", { exact: true }).fill(password);
    await customer.getByRole("button", { name: "Sign in", exact: true }).click();
  }
  await expect(customer.getByRole("button", { name: "Allow access", exact: true })).toBeVisible();
  await customerNavigation(customer);
  await customer.screenshot({
    path: test.info().outputPath("customer-consent-320.png"),
    fullPage: true,
  });

  await customer.goto(base + "/recovery");
  await customer.getByLabel("Email address", { exact: true }).fill(email);
  await customer.getByRole("button", { name: "Continue", exact: true }).click();
  await customerNavigation(customer);
  await customer.goto(await mail(request, email, "recovery"));
  await customer.getByLabel("New password", { exact: true }).fill(password + " replacement");
  await customer.getByRole("button", { name: "Continue", exact: true }).click();
  await customerNavigation(customer);
  expect(await customer.content()).not.toContain(password);
  for (const policy of ["closed", "invite_only"]) {
    const settings = await adminCall(adminBase + "/settings");
    await adminCall(
      adminBase + "/settings",
      { expected_revision: settings.revision, signup_policy: policy },
      "PUT",
    );
    await customer.goto(base + "/login");
    await expect(
      customer.getByRole("link", { name: "Create an account", exact: true }),
    ).toHaveCount(0);
    await customerNavigation(customer);
    await customer.goto(base + "/signup");
    await expect(
      customer.getByRole("heading", { name: "Signup unavailable", exact: true }),
    ).toBeVisible();
    await customerNavigation(customer);
  }
  await customer.goto(
    origin + mount + "/identity-directories/00000000-0000-0000-0000-000000000000/login",
  );
  await customerNavigation(customer);
  await expect(customer.locator("body")).not.toContainText("Auth360 platform");
  await native.close();
});
