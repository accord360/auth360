import { test, expect, type APIRequestContext, type Page } from "@playwright/test";
const api = process.env.CUSTOMER_UI_TEST_API!,
  control = process.env.CUSTOMER_UI_TEST_CONTROL!;
let admin: string, directory: string;
async function call(
  request: APIRequestContext,
  path: string,
  body?: unknown,
  method = body ? "POST" : "GET",
) {
  const response = await request.fetch(api + path, {
    method,
    headers: admin ? { Authorization: `Bearer ${admin}` } : {},
    data: body,
  });
  expect(response.ok(), `${method} ${path}: ${response.status()}`).toBeTruthy();
  return response.json();
}
async function mail(request: APIRequestContext, recipient: string, purpose: string) {
  let link = "";
  await expect
    .poll(async () => {
      const links: string[] = await (
        await request.get(control + "/mail?recipient=" + encodeURIComponent(recipient))
      ).json();
      link = links.filter((v) => v.includes("/" + purpose + "?")).at(-1) ?? "";
      return !!link;
    })
    .toBeTruthy();
  return link;
}
async function authenticator(page: Page, transport: "internal" | "usb" = "internal") {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const added = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport,
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, id: added.authenticatorId };
}
async function register(page: Page, name: string) {
  await expect(page.getByRole("heading", { name: "Name your passkey" })).toBeVisible();
  await page.getByLabel("Passkey name", { exact: true }).fill(name);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.locator("form[data-passkey-kind]")).toHaveAttribute(
    "data-passkey-kind",
    "registration",
  );
  const html = await page.content();
  expect(html).not.toContain("enrollment_grant");
  expect(html).not.toContain("server_state");
  expect(html).not.toContain("access_token");
  await page.getByRole("button", { name: "Create passkey", exact: true }).click();
}
async function login(page: Page, email: string) {
  await page.goto(`/identity-directories/${directory}/passkeys/login`);
  await page.getByLabel("Email address or username", { exact: true }).fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Use passkey", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/identity-directories/${directory}/account$`));
}
test.beforeAll(async ({ request }) => {
  let result = await request.post(api + "/v1/admin/auth/login", {
    data: { identifier: "owner@example.test", password: "fixture owner password" },
  });
  if (!result.ok()) {
    result = await request.post(api + "/v1/admin/auth/login", {
      data: { identifier: "owner@example.test", password: " correct café " },
    });
    expect(result.ok()).toBeTruthy();
    admin = (await result.json()).access_token;
    await call(request, "/v1/admin/me/password", {
      current_password: " correct café ",
      new_password: "fixture owner password",
    });
    result = await request.post(api + "/v1/admin/auth/login", {
      data: { identifier: "owner@example.test", password: "fixture owner password" },
    });
  }
  admin = (await result.json()).access_token;
  directory = (
    await call(request, "/v1/admin/identity-directories", { name: "Passkey browser fixtures" })
  ).id;
  await call(
    request,
    `/v1/admin/identity-directories/${directory}/settings`,
    { expected_revision: 1, signup_policy: "open", allow_organization_creation: true },
    "PUT",
  );
  const policy = await call(
    request,
    `/v1/admin/identity-directories/${directory}/passkey-policy/apply`,
    { expected_revision: 2, allow_passkeys: true, require_passkey: false },
  );
  expect(policy.applied).toBe(true);
});
test.beforeEach(async ({ request, page }) => {
  const mount = process.env.CUSTOMER_UI_TEST_MOUNT;
  if (mount) {
    const goto = page.goto.bind(page);
    page.goto = (url, options) => goto(url.startsWith("/") ? mount + url : url, options);
  }
  await request.post(control + "/reset-attempts");
});

test("passkeys: password-free signup, backup, rotation, lost-all recovery and fresh sign-in", async ({
  page,
  request,
}) => {
  test.setTimeout(90000);
  const first = await authenticator(page),
    base = `/identity-directories/${directory}/passkeys`,
    email = "passkey-browser@example.test";
  await page.goto(base + "/signup");
  await expect(page.locator('input[name="password"]')).toHaveCount(0);
  await page.getByLabel("Email address", { exact: true }).fill(email);
  await page.getByLabel("Display name", { exact: true }).fill("Passkey browser");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(await mail(request, email, "passkey_signup"));
  await expect(page).toHaveURL(new RegExp(base + "/verify$"));
  await page.getByRole("button", { name: "Confirm and continue" }).click();
  await register(page, "Original authenticator");
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  const codes = (await page.getByLabel("One-time recovery codes").inputValue()).trim().split("\n");
  expect(codes).toHaveLength(8);
  expect(await page.locator("script[src]").count()).toBe(0);
  await page.getByRole("button", { name: "I saved my codes — activate passkey" }).click();
  await login(page, email);
  await request.post(control + "/reset-attempts");
  await page.goto(base + "/manage");
  await page.getByRole("button", { name: "Verify and add a backup" }).click();
  await page.getByRole("button", { name: "Use passkey", exact: true }).click();
  const second = await authenticator(page, "usb");
  await register(page, "Backup authenticator");
  await expect(page.getByRole("heading", { name: "Activate your backup passkey" })).toBeVisible();
  await expect(page.getByLabel("One-time recovery codes")).toHaveCount(0);
  await page.getByRole("button", { name: "Activate backup passkey", exact: true }).click();
  await login(page, email);
  await page.goto(base + "/manage");
  await expect(
    page.getByRole("heading", { name: "Backup authenticator", exact: true }),
  ).toBeVisible();
  await request.post(control + "/reset-attempts");
  await page.getByRole("button", { name: "Verify and replace recovery codes" }).click();
  await page.getByRole("button", { name: "Use passkey", exact: true }).click();
  const rotated = (await page.getByLabel("One-time recovery codes").inputValue())
    .trim()
    .split("\n");
  expect(rotated).toHaveLength(8);
  expect(rotated).not.toEqual(codes);
  await first.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: first.id });
  await second.cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: second.id });
  await request.post(control + "/reset-attempts");
  await page.goto(base + "/recovery");
  await page.getByLabel("Email address", { exact: true }).fill(email);
  await page.getByLabel("Saved recovery code", { exact: true }).fill(rotated[0]);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(await mail(request, email, "passkey_recovery"));
  await page.getByRole("button", { name: "Confirm and continue" }).click();
  await authenticator(page);
  await register(page, "Replacement authenticator");
  const replacement = (await page.getByLabel("One-time recovery codes").inputValue())
    .trim()
    .split("\n");
  expect(replacement).not.toEqual(rotated);
  await page.getByRole("button", { name: "I saved my codes — activate passkey" }).click();
  await page.goto(`/identity-directories/${directory}/account`);
  await expect(page).toHaveURL(/\/login$/);
  await login(page, email);
  await page.goto(base + "/manage");
  await expect(
    page.getByRole("heading", { name: "Replacement authenticator", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Original authenticator", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("heading", { name: "Backup authenticator", exact: true }),
  ).toHaveCount(0);
  const stored = await page.evaluate(() => ({
    local: Object.entries(localStorage),
    session: Object.entries(sessionStorage),
  }));
  expect(stored.local).toEqual([]);
  expect(stored.session.every(([key]) => key === "tsr-scroll-restoration-v1_3")).toBe(true);
  for (const code of [...codes, ...rotated, ...replacement])
    expect(JSON.stringify(stored)).not.toContain(code);
  const users = await call(request, `/v1/admin/identity-directories/${directory}/users`);
  const user = users.items.find((value: { identifier: string }) => value.identifier === email);
  expect(user).toBeTruthy();
  // Independent RP validates nonce, issuer, audience, signature and PKCE while
  // the passkey login preserves the frozen organization and application state.
  const rp = process.env.CUSTOMER_UI_TEST_RP!,
    adminBase = `/v1/admin/identity-directories/${directory}`;
  const signing = await call(request, adminBase + "/signing-keys", {});
  await call(request, `${adminBase}/signing-keys/${signing.id}/activate`, {
    expected_revision: signing.revision,
  });
  const org = await call(request, adminBase + "/organizations", {
    name: "Passkey RP organization",
    owner_id: user.id,
  });
  const client = await call(request, adminBase + "/clients", {
    name: "Passkey independent RP",
    enabled: true,
    token_endpoint_auth_method: "client_secret_basic",
    authorization_code: true,
    refresh_token: true,
    client_credentials: false,
    require_pkce: true,
    require_dpop: false,
    require_organization: true,
    redirect_uris: [rp + "/callback"],
    post_logout_redirect_uris: [rp + "/signedout"],
    oidc_scopes: ["openid", "email"],
    scope_ids: [],
  });
  const secret = await call(request, `${adminBase}/clients/${client.id}/secret`, {
    expected_revision: client.revision,
  });
  await call(request, `${adminBase}/clients/${client.id}/users`, { subject_id: user.id });
  const currentClient = await call(request, `${adminBase}/clients/${client.id}`);
  await call(request, `${adminBase}/passkey-policy/apply`, {
    client_id: client.id,
    expected_revision: currentClient.revision,
    require_passkey: true,
  });
  await request.post(control, {
    data: {
      client: client.id,
      secret: secret.client_secret,
      directory,
      issuer: (await call(request, adminBase)).issuer,
      protocol: `/directories/${directory}/oauth`,
      organization_id: org.id,
      expected_email: email,
    },
  });
  await page.context().clearCookies();
  await request.post(control + "/reset-attempts");
  await page.goto(rp + "/start");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByRole("link", { name: "Sign in with a passkey", exact: true }).click();
  await page.getByLabel("Email address or username", { exact: true }).fill(email);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Use passkey", exact: true }).click();
  await expect(page.getByText(`Organization: ${org.id}`, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Allow access", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Refreshed", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Dashboard", exact: true }).click();
  await page.getByRole("button", { name: "UserInfo", exact: true }).click();
  await expect(page.getByRole("heading", { name: "UserInfo verified", exact: true })).toBeVisible();
});

test("passkeys: existing password account enrollment preserves its password", async ({
  page,
  request,
}) => {
  test.setTimeout(60000);
  await authenticator(page);
  const base = `/identity-directories/${directory}`,
    email = "password-to-passkey@example.test",
    password = "customer passkey fixture password";
  await page.goto(base + "/signup");
  await page.getByLabel("Email address", { exact: true }).fill(email);
  await page.getByLabel("Display name", { exact: true }).fill("Password owner");
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create account", exact: true }).click();
  await page.goto(await mail(request, email, "activation"));
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(base + "/login");
  await page.getByLabel("Email address or username", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.goto(base + "/passkeys/enroll");
  await page.getByLabel("Current password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Verify password", exact: true }).click();
  await register(page, "Password owner passkey");
  await page.getByRole("button", { name: "I saved my codes — activate passkey" }).click();
  await login(page, email);
  await page.goto(base + "/account/security");
  await expect(
    page.getByText("A password is configured for this account. Use the secure form to change it."),
  ).toBeVisible();
});

test("passkeys: external-only account enrolls through action-bound fresh provider proof", async ({
  page,
  request,
}) => {
  test.setTimeout(60000);
  await authenticator(page);
  const provider = await call(
    request,
    `/v1/admin/identity-directories/${directory}/identity-providers`,
    {
      name: "Passkey fixture provider",
      kind: "oidc",
      issuer: process.env.CUSTOMER_UI_TEST_PROVIDER,
      client_id: "fixture-client",
    },
  );
  await call(
    request,
    `/v1/admin/identity-directories/${directory}/identity-providers/${provider.id}/secret`,
    { expected_revision: 1, secret: "fixture-provider-secret" },
  );
  await call(
    request,
    `/v1/admin/identity-directories/${directory}/identity-providers/${provider.id}`,
    { expected_revision: 2, name: "Passkey fixture provider", enabled: true },
    "PATCH",
  );
  const base = `/identity-directories/${directory}`;
  await page.goto(base + "/login");
  await page.getByRole("button", { name: "Continue with Passkey fixture provider" }).click();
  await expect(page).toHaveURL(new RegExp(base + "/account$"));
  await page.goto(base + "/passkeys/enroll");
  await expect(page.locator('input[name="password"]')).toHaveCount(0);
  await page.getByRole("button", { name: "Verify with linked provider", exact: true }).click();
  await register(page, "External-only owner's passkey");
  await page.getByRole("button", { name: "I saved my codes — activate passkey" }).click();
  await login(page, "external@example.test");
  await page.goto(base + "/account/security");
  await expect(
    page.getByText(
      "No password is configured. Your passkeys and saved recovery kit protect access.",
    ),
  ).toBeVisible();
});
