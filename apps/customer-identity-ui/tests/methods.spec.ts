import { test, expect } from "@playwright/test";
const api = process.env.CUSTOMER_UI_TEST_API!;
test("authentication methods: dedicated page previews safe changes and hosted methods match", async ({
  page,
  request,
}) => {
  const mount = process.env.CUSTOMER_UI_TEST_MOUNT ?? "";
  const go = (path: string) => page.goto(mount + path);
  let login = await request.post(api + "/v1/admin/auth/login", {
    data: { identifier: "owner@example.test", password: "fixture owner password" },
  });
  if (!login.ok()) {
    login = await request.post(api + "/v1/admin/auth/login", {
      data: { identifier: "owner@example.test", password: " correct café " },
    });
    const initial = (await login.json()).access_token;
    expect(
      (
        await request.post(api + "/v1/admin/me/password", {
          headers: { Authorization: `Bearer ${initial}` },
          data: { current_password: " correct café ", new_password: "fixture owner password" },
        })
      ).ok(),
    ).toBeTruthy();
    login = await request.post(api + "/v1/admin/auth/login", {
      data: { identifier: "owner@example.test", password: "fixture owner password" },
    });
  }
  const admin = (await login.json()).access_token;
  const created = await request.post(api + "/v1/admin/identity-directories", {
    headers: { Authorization: `Bearer ${admin}` },
    data: { name: "Authentication methods browser" },
  });
  const directory = (await created.json()).id;
  expect(
    (
      await request.put(`${api}/v1/admin/identity-directories/${directory}/settings`, {
        headers: { Authorization: `Bearer ${admin}` },
        data: { expected_revision: 1, signup_policy: "open" },
      })
    ).ok(),
  ).toBeTruthy();
  const base = `/admin/identity-directories/${directory}`;
  await go("/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await go(base + "/settings");
  await page.getByRole("link", { name: "Authentication methods", exact: true }).first().click();
  await expect(
    page.getByRole("heading", { name: "Authentication methods", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Authentication methods", exact: true }).first(),
  ).toHaveAttribute("aria-current", "page");
  const savedCardsBefore = await page
    .getByRole("region", { name: "Saved authentication methods" })
    .innerText();
  const savedBefore = await (
    await request.get(`${api}/v1/admin/identity-directories/${directory}/authentication-methods`, {
      headers: { Authorization: `Bearer ${admin}` },
    })
  ).json();
  await page.getByLabel("Allow passwords", { exact: true }).selectOption("false");
  await expect(page.getByRole("status").filter({ hasText: "Unsaved changes." })).toBeVisible();
  await expect(page.getByRole("region", { name: "Saved authentication methods" })).toHaveText(
    savedCardsBefore,
    { useInnerText: true },
  );
  expect(
    await (
      await request.get(
        `${api}/v1/admin/identity-directories/${directory}/authentication-methods`,
        { headers: { Authorization: `Bearer ${admin}` } },
      )
    ).json(),
  ).toEqual(savedBefore);
  await page.getByLabel("Allow passkeys", { exact: true }).selectOption("false");
  await page.getByRole("button", { name: "Preview changes", exact: true }).click();
  await expect(
    page.getByText("Keep at least one configured sign-in method enabled.", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Apply changes — blocked", exact: true }),
  ).toBeDisabled();
  expect(
    await (
      await request.get(
        `${api}/v1/admin/identity-directories/${directory}/authentication-methods`,
        { headers: { Authorization: `Bearer ${admin}` } },
      )
    ).json(),
  ).toEqual(savedBefore);
  await page.getByRole("link", { name: "Back to edit", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "Unsaved changes." })).toBeVisible();
  await expect(page.getByRole("region", { name: "Saved authentication methods" })).toHaveText(
    savedCardsBefore,
    { useInnerText: true },
  );
  expect(
    await (
      await request.get(
        `${api}/v1/admin/identity-directories/${directory}/authentication-methods`,
        { headers: { Authorization: `Bearer ${admin}` } },
      )
    ).json(),
  ).toEqual(savedBefore);
  await page.getByLabel("Allow passwords", { exact: true }).selectOption("false");
  await page.getByLabel("Allow passkeys", { exact: true }).selectOption("true");
  await page.getByRole("button", { name: "Preview changes", exact: true }).click();
  await page.getByRole("button", { name: "Apply changes", exact: true }).click();
  await page.setViewportSize({ width: 1704, height: 960 });
  await expect(
    page.getByRole("heading", { name: "Authentication policy applied", exact: true }),
  ).toBeVisible();
  const wide = await page.locator(".console-topbar").boundingBox();
  await page.screenshot({
    path: test.info().outputPath("policy-applied-wide.png"),
    fullPage: true,
  });
  expect(wide!.x + wide!.width).toBeGreaterThan(1700);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(
    page.getByRole("link", { name: "Return to authentication methods", exact: true }),
  ).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.screenshot({
    path: test.info().outputPath("policy-applied-narrow.png"),
    fullPage: true,
  });
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.getByRole("link", { name: "Return to authentication methods", exact: true }).click();
  await expect(page.getByLabel("Allow passwords", { exact: true })).toHaveValue("false");
  await expect(page.getByLabel("Allow passkeys", { exact: true })).toHaveValue("true");
  await expect(page.getByLabel("Require passkeys", { exact: true })).toHaveValue("false");
  await expect(
    page.getByRole("link", { name: "Manage identity providers", exact: true }),
  ).toBeVisible();
  await page.screenshot({
    path: test.info().outputPath("authentication-methods.png"),
    fullPage: true,
  });
  for (const kind of ["login", "signup"]) {
    await go(`/identity-directories/${directory}/${kind}`);
    await expect(page.locator('input[name="password"]')).toHaveCount(0);
    await expect(
      page.getByRole("link", {
        name: kind === "login" ? "Sign in with a passkey" : "Create account with a passkey",
        exact: true,
      }),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Forgot password?", exact: true })).toHaveCount(0);
  }
  await go(base + "/authentication-methods");
  await page.getByLabel("Allow passwords", { exact: true }).selectOption("true");
  await page.getByRole("button", { name: "Preview changes", exact: true }).click();
  await page.getByRole("button", { name: "Apply changes", exact: true }).click();
  await go(`/identity-directories/${directory}/login`);
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Sign in with a passkey", exact: true }),
  ).toBeVisible();
  // A real application dependency is named and links to an editable scoped policy.
  const createdApp = await request.post(
    `${api}/v1/admin/identity-directories/${directory}/clients`,
    {
      headers: { Authorization: `Bearer ${admin}` },
      data: {
        name: "Sales Genie fixture",
        enabled: true,
        token_endpoint_auth_method: "none",
        authorization_code: true,
        refresh_token: true,
        client_credentials: false,
        require_pkce: true,
        require_dpop: false,
        redirect_uris: ["https://example.test/callback"],
        post_logout_redirect_uris: [],
        oidc_scopes: ["openid"],
        scope_ids: [],
      },
    },
  );
  expect(createdApp.ok(), `Create fixture application: ${createdApp.status()}`).toBeTruthy();
  const app = await createdApp.json();
  expect(
    (
      await request.post(`${api}/v1/admin/identity-directories/${directory}/passkey-policy/apply`, {
        headers: { Authorization: `Bearer ${admin}` },
        data: { client_id: app.id, expected_revision: app.revision, require_passkey: true },
      })
    ).ok(),
  ).toBeTruthy();
  await go(base + "/authentication-methods");
  await page.getByLabel("Allow passkeys", { exact: true }).selectOption("false");
  await page.getByRole("button", { name: "Preview changes", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Changes cannot be applied", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Apply changes — blocked", exact: true }),
  ).toBeDisabled();
  const blocker = page.getByRole("link", {
    name: "Review Sales Genie fixture authentication",
    exact: true,
  });
  await expect(blocker).toHaveAttribute("href", `${mount}${base}/clients/${app.id}#authentication`);
  const unchanged = await request.get(
    `${api}/v1/admin/identity-directories/${directory}/authentication-methods?client_id=${app.id}`,
    { headers: { Authorization: `Bearer ${admin}` } },
  );
  expect((await unchanged.json()).passkey_required).toBe(true);
  await page.screenshot({
    path: test.info().outputPath("blocked-policy-preview.png"),
    fullPage: true,
  });
  await blocker.click();
  await expect(
    page.getByRole("heading", { name: "Application authentication", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByLabel("Require passkeys for this application", { exact: true }),
  ).toHaveValue("true");
  await page
    .getByLabel("Require passkeys for this application", { exact: true })
    .selectOption("false");
  await page.getByRole("button", { name: "Preview application policy", exact: true }).click();
  await expect(page.locator('input[name="client_id"]')).toHaveValue(app.id);
  await expect(page.getByRole("row", { name: /Require passkeys/ })).toContainText("Not required");
  await page.getByRole("button", { name: "Apply changes", exact: true }).click();
  await page.getByRole("link", { name: "Return to application", exact: true }).click();
  await expect(
    page.getByLabel("Require passkeys for this application", { exact: true }),
  ).toHaveValue("false");
  // Regression: disabling passkeys must remain Disabled through review and apply.
  await go(base + "/authentication-methods");
  await page.getByLabel("Allow passkeys", { exact: true }).selectOption("false");
  await page.getByRole("button", { name: "Preview changes", exact: true }).click();
  const passkeyRow = page.getByRole("row", { name: /Allow passkeys/ });
  await expect(passkeyRow.getByRole("cell").nth(0)).toHaveText("Allowed");
  await expect(passkeyRow.getByRole("cell").nth(1)).toHaveText("Disabled");
  await expect(passkeyRow).toContainText("Changed");
  await expect(page.getByRole("textbox", { name: /Client id/i })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: "Switch directory" })).toHaveCount(0);
  await expect(page.locator('input[name="client_id"]')).toHaveValue("");
  await expect(page.locator('input[name="allow_passkeys"]')).toHaveValue("false");
  await expect(page.getByRole("navigation", { name: "Main navigation" })).toBeVisible();
  await page.getByRole("link", { name: "Back to edit", exact: true }).click();
  await expect(page.getByLabel("Allow passkeys", { exact: true })).toHaveValue("false");
  await page.getByRole("button", { name: "Preview changes", exact: true }).click();
  await page.screenshot({ path: test.info().outputPath("policy-preview.png"), fullPage: true });
  await page.getByRole("button", { name: "Apply changes", exact: true }).click();
  await page.getByRole("link", { name: "Return to authentication methods", exact: true }).click();
  await expect(page.getByLabel("Allow passkeys", { exact: true })).toHaveValue("false");
  const actual = await request.get(`${api}/v1/identity-directories/${directory}/auth/options`);
  expect((await actual.json()).passkeys_allowed).toBe(false);
  for (const kind of ["login", "signup"]) {
    await go(`/identity-directories/${directory}/${kind}`);
    await expect(page.locator('input[name="password"]')).toHaveCount(1);
    await expect(page.locator(`a[href$="/passkeys/${kind}"]`)).toHaveCount(0);
  }
});
