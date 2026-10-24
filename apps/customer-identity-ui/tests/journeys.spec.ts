import { test, expect, type APIRequestContext } from "@playwright/test";
const api = process.env.CUSTOMER_UI_TEST_API!,
  ui = process.env.CUSTOMER_UI_TEST_ORIGIN!,
  control = process.env.CUSTOMER_UI_TEST_CONTROL!;
test.describe.configure({ mode: "serial" });
let admin: string, directory: string, other: string;
// Independent cases must not consume each other's real API rate-limit budget.
test.beforeEach(async ({ request }) => {
  expect((await request.post(control + "/reset-attempts")).status()).toBe(204);
});
async function call(
  request: APIRequestContext,
  path: string,
  body?: unknown,
  token = admin,
  method = body ? "POST" : "GET",
) {
  const response = await request.fetch(api + path, {
    method,
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    data: body,
  });
  expect(response.ok(), `${method} ${path}: ${response.status()}`).toBeTruthy();
  return response.json();
}
test.beforeAll(async ({ browser, request }) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(ui + "/admin/login");
  await expect(page.locator("h1")).toHaveCSS("font-size", "30px");
  await expect(page).toHaveTitle("Administrator sign in · Customer Identity");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill(" correct café ");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page).toHaveURL(/rotate-password/);
  await page.getByLabel("Current password", { exact: true }).fill(" correct café ");
  await page.getByLabel("New password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  await context.close();
  admin = (
    await call(
      request,
      "/v1/admin/auth/login",
      { identifier: "owner@example.test", password: "fixture owner password" },
      "",
    )
  ).access_token;
  directory = (await call(request, "/v1/admin/identity-directories", { name: "Acme Customers" }))
    .id;
  other = (await call(request, "/v1/admin/identity-directories", { name: "Separate directory" }))
    .id;
  for (const id of [directory, other])
    await call(
      request,
      `/v1/admin/identity-directories/${id}/settings`,
      { expected_revision: 1, signup_policy: "open", allow_organization_creation: true },
      admin,
      "PUT",
    );
});
test("administrator SSR, directory detail, editable forms and permission boundaries", async ({
  page,
}) => {
  await page.goto("/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Acme Customers", exact: true })).toBeVisible();
  await page
    .locator("article")
    .filter({ hasText: "Acme Customers" })
    .getByText("View details")
    .click();
  await expect(page.getByRole("heading", { name: "Acme Customers", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Groups", exact: true }).click();
  await page.locator("summary").filter({ hasText: "Create" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Engineering");
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Engineering", exact: true })).toBeVisible();
});
test("native signup, activation, customer login and isolated account", async ({
  browser,
  request,
}) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(`${ui}/identity-directories/${directory}/signup`);
  await page.getByLabel("Display name", { exact: true }).fill("Solo Founder");
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  let links: string[] = [];
  await expect
    .poll(
      async () => {
        links = await (await request.get(control + "/mail?recipient=solo@example.test")).json();
        return links.length;
      },
      { timeout: 15000 },
    )
    .toBeGreaterThan(0);
  await page.goto(links.at(-1)!);
  await expect(page).not.toHaveURL(/token=/);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(`${ui}/identity-directories/${directory}/login`);
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Solo Founder", exact: true })).toBeVisible();
  const html = await page.content();
  expect(html).not.toContain("customer fixture password");
  expect(html).not.toContain("access_token");
  await page.goto(ui + "/admin/account");
  await expect(page).toHaveURL(/admin\/login/);
  await page.goto(`${ui}/identity-directories/${other}/account`);
  await expect(page).toHaveURL(new RegExp(`${other}/login`));
  await context.close();
});
test("CSRF, health and malformed callbacks fail without secret disclosure", async ({ request }) => {
  expect((await request.get(ui + "/health/live")).status()).toBe(200);
  expect((await request.get(ui + "/health/ready")).status()).toBe(200);
  const forged = await request.post(ui + "/admin/login", {
    headers: { Origin: "https://foreign.test" },
    form: { identifier: "owner@example.test", password: "canary-secret", _csrf: "forged" },
  });
  expect(forged.status()).toBe(403);
  expect(await forged.text()).not.toContain("canary-secret");
  const response = await request.get(
    ui + "/authorize?identity_directory_id=invalid&interaction=canary-proof",
  );
  expect(response.status()).toBeGreaterThanOrEqual(400);
  expect(await response.text()).not.toContain("canary-proof");
});
test("full administration inventory renders and customer cookies cannot enter any screen", async ({
  browser,
  request,
}) => {
  const ctx = await browser.newContext(),
    page = await ctx.newPage();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const base = `/v1/admin/identity-directories/${directory}`;
  const group = await call(request, base + "/groups", { name: "Operations" });
  const resource = await call(request, base + "/resource-servers", {
    name: "Service",
    audience: "https://service.example.test",
    enabled: true,
    slug: "service",
  });
  const role = await call(request, base + "/roles", {
    name: "Reader",
    enabled: true,
    scope_ids: [],
  });
  const client = await call(request, base + "/clients", {
    name: "Browser application",
    enabled: true,
    token_endpoint_auth_method: "none",
    authorization_code: true,
    refresh_token: false,
    client_credentials: false,
    require_pkce: true,
    require_dpop: false,
    redirect_uris: ["https://app.example.test/callback"],
    post_logout_redirect_uris: [],
    oidc_scopes: ["openid"],
    scope_ids: [],
  });
  const key = await call(request, base + "/signing-keys", {});
  const provider = await call(request, base + "/identity-providers", {
    name: "Fixture Provider",
    kind: "oidc",
    issuer: process.env.CUSTOMER_UI_TEST_PROVIDER,
    client_id: "fixture-client",
  });
  const customer = await call(request, base + "/users", {
    identifier: "pending@example.test",
    display_name: "Pending Customer",
  });
  const suffixes = [
    "users",
    `users/${customer.id}`,
    `users/${customer.id}/roles`,
    `users/${customer.id}/effective-authority`,
    "groups",
    `groups/${group.id}`,
    `groups/${group.id}/members`,
    `groups/${group.id}/roles`,
    "resource-servers",
    `resource-servers/${resource.id}`,
    `resource-servers/${resource.id}/scopes`,
    "roles",
    `roles/${role.id}`,
    "clients",
    `clients/${client.id}`,
    `clients/${client.id}/users`,
    `clients/${client.id}/groups`,
    "identity-providers",
    `identity-providers/${provider.id}`,
    "signing-keys",
    `signing-keys/${key.id}`,
    "audit-events",
    "settings",
    "organizations",
  ];
  const outsider = await browser.newContext();
  const out = await outsider.newPage();
  for (const suffix of suffixes) {
    const path = `/admin/identity-directories/${directory}/${suffix}`;
    await page.goto(ui + path);
    await expect(
      page.getByRole("heading", { name: "Page unavailable", exact: true }),
      path,
    ).toHaveCount(0);
    await expect(page.locator("main h1")).toBeVisible();
    await out.goto(ui + path);
    await expect(out).toHaveURL(/admin\/login/);
  }
  await page.goto(ui + "/admin/account");
  await expect(page.getByRole("heading", { name: "Page unavailable", exact: true })).toHaveCount(0);
  await page.goto(ui + "/admin/administrators");
  await expect(page.locator("main h1")).toHaveText("administrators");
  await ctx.close();
  await outsider.close();
});
test("external login is server-consumed, supports password enrollment and preserves direct callback compatibility", async ({
  browser,
  request,
}) => {
  const dir = (
      await call(request, "/v1/admin/identity-directories", { name: "External directory" })
    ).id,
    base = `/v1/admin/identity-directories/${dir}`;
  await call(
    request,
    base + "/settings",
    { expected_revision: 1, signup_policy: "open" },
    admin,
    "PUT",
  );
  const p = await call(request, base + "/identity-providers", {
    name: "Trusted Provider",
    kind: "oidc",
    issuer: process.env.CUSTOMER_UI_TEST_PROVIDER,
    client_id: "fixture-client",
  });
  await call(request, `${base}/identity-providers/${p.id}/secret`, {
    expected_revision: 1,
    secret: "fixture-provider-secret",
  });
  await call(
    request,
    `${base}/identity-providers/${p.id}`,
    { expected_revision: 2, name: "Trusted Provider", enabled: true },
    admin,
    "PATCH",
  );
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  let exposed = false;
  page.on("response", (r) => {
    if (
      r.url().startsWith(ui) &&
      r.headers()["content-type"]?.includes("application/json") &&
      r.url().includes("/callback")
    )
      exposed = true;
  });
  await page.goto(`${ui}/identity-directories/${dir}/login`);
  await page.getByRole("button", { name: "Continue with Trusted Provider" }).click();
  await expect(page.getByRole("heading", { name: "External Customer", exact: true })).toBeVisible();
  expect(exposed).toBe(false);
  await page.getByRole("link", { name: "Create a password", exact: true }).click();
  await page.getByLabel("Password", { exact: true }).fill("external fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page).toHaveURL(/\/login$/);
  const direct = await request.post(
    `${api}/v1/identity-directories/${dir}/auth/external/${p.id}/start`,
    { headers: { Origin: ui }, data: {} },
  );
  expect(direct.ok()).toBeTruthy();
  const auth = new URL((await direct.json()).authorization_url);
  expect(new URL(auth.searchParams.get("redirect_uri")!).origin).toBe(api);
  await ctx.close();
});
test("customer organizations, invitations, membership and ownership screens", async ({
  browser,
  request,
}) => {
  const login = await call(
    request,
    `/v1/identity-directories/${directory}/auth/login`,
    { identifier: "solo@example.test", password: "customer fixture password" },
    "",
  );
  const org = await call(
    request,
    `/v1/identity-directories/${directory}/organizations`,
    { name: "Founders" },
    login.access_token,
  );
  const ctx = await browser.newContext(),
    page = await ctx.newPage();
  await page.goto(`${ui}/identity-directories/${directory}/login`);
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  for (const suffix of [
    "organizations",
    `organizations/${org.id}`,
    `organizations/${org.id}/members`,
    `organizations/${org.id}/invitations`,
  ]) {
    await page.goto(`${ui}/identity-directories/${directory}/${suffix}`);
    await expect(page.getByRole("heading", { name: "Page unavailable", exact: true })).toHaveCount(
      0,
    );
  }
  await page.locator("summary").filter({ hasText: "Send invitation" }).click();
  await page.getByLabel("Identifier", { exact: true }).fill("future@example.test");
  await page.getByLabel("Role", { exact: true }).fill("member");
  await page.getByRole("button", { name: "Send invitation", exact: true }).click();
  await expect(page.getByText("future@example.test", { exact: true })).toBeVisible();
  await ctx.close();
});
test("hosted authorization completes a real independently verified RP exchange without JavaScript", async ({
  browser,
  request,
}) => {
  const rp = process.env.CUSTOMER_UI_TEST_RP!,
    base = `/v1/admin/identity-directories/${directory}`;
  const keys = await call(request, base + "/signing-keys");
  const staged = keys.items[0];
  await call(request, `${base}/signing-keys/${staged.id}/activate`, {
    expected_revision: staged.revision,
  });
  const client = await call(request, base + "/clients", {
    name: "Independent RP",
    enabled: true,
    token_endpoint_auth_method: "client_secret_basic",
    authorization_code: true,
    refresh_token: true,
    client_credentials: false,
    require_pkce: true,
    require_dpop: false,
    redirect_uris: [rp + "/callback"],
    post_logout_redirect_uris: [rp + "/signedout"],
    oidc_scopes: ["openid", "email"],
    scope_ids: [],
  });
  const secret = await call(request, `${base}/clients/${client.id}/secret`, {
    expected_revision: 1,
  });
  const customerLogin = await call(
    request,
    `/v1/identity-directories/${directory}/auth/login`,
    { identifier: "solo@example.test", password: "customer fixture password" },
    "",
  );
  const profile = await call(
    request,
    `/v1/identity-directories/${directory}/me`,
    undefined,
    customerLogin.access_token,
  );
  await call(request, `${base}/clients/${client.id}/users`, { subject_id: profile.id });
  await request.post(control, {
    data: {
      client: client.id,
      secret: secret.client_secret,
      directory,
      issuer: (await call(request, base)).issuer,
      protocol: `/directories/${directory}/oauth`,
    },
  });
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  await page.goto(rp + "/start");
  await expect(page).toHaveURL(new RegExp(`${directory}/login`));
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Continue to Independent RP" })).toBeVisible();
  await page.getByRole("button", { name: "Allow access", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Signed in", exact: true })).toBeVisible();
  await expect(
    page.getByText("Independent signature, issuer, audience, nonce and expiry verified."),
  ).toBeVisible();
  await ctx.close();
});
test("native administrator invitation, scoped grants and stale permission denial", async ({
  browser,
  request,
}) => {
  const invite = await call(request, "/v1/admin/administrators/invitations", {
    identifier: "delegate@example.test",
    display_name: "Delegate",
  });
  let links: string[] = [];
  await expect
    .poll(
      async () => {
        links = await (await request.get(control + "/mail?recipient=delegate@example.test")).json();
        return links.length;
      },
      { timeout: 15000 },
    )
    .toBeGreaterThan(0);
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  await page.goto(links.at(-1)!);
  await expect(page).not.toHaveURL(/token=/);
  await page.getByLabel("Password", { exact: true }).fill("delegate fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  const grant = crypto.randomUUID();
  await call(
    request,
    `/v1/admin/administrators/${invite.administrator_id}/grants/${grant}`,
    {
      expected_revision: 0,
      identity_directory_id: directory,
      deployment_owner: false,
      permissions: ["directory.read", "groups.read"],
    },
    admin,
    "PUT",
  );
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("delegate@example.test");
  await page.getByLabel("Password", { exact: true }).fill("delegate fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(`${ui}/admin/identity-directories/${directory}/groups`);
  await expect(page.locator("main h1")).toHaveText("groups");
  await expect(page.locator("summary").filter({ hasText: "Create" })).toHaveCount(0);
  await call(
    request,
    `/v1/admin/administrators/${invite.administrator_id}/grants/${grant}`,
    { expected_revision: 1 },
    admin,
    "DELETE",
  );
  await page.reload();
  await expect(page.getByRole("heading", { name: "Page unavailable", exact: true })).toBeVisible();
  await ctx.close();
});
test("native recovery replaces credentials and rejects replayed proofs", async ({
  browser,
  request,
}) => {
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  await page.goto(`${ui}/identity-directories/${directory}/recovery`);
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  let links: string[] = [];
  await expect
    .poll(
      async () => {
        links = (
          await (await request.get(control + "/mail?recipient=solo@example.test")).json()
        ).filter((v: string) => v.includes("/recovery?"));
        return links.length;
      },
      { timeout: 15000 },
    )
    .toBeGreaterThan(0);
  await page.goto(links.at(-1)!);
  await page.getByLabel("New password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  await page.goto(links.at(-1)!);
  await page.getByLabel("New password", { exact: true }).fill("replayed fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Unable to complete request", exact: true }),
  ).toBeVisible();
  await ctx.close();
});
test("explicit linking, unlinking and provider denial preserve browser and identity binding", async ({
  browser,
  request,
}) => {
  const base = `/v1/admin/identity-directories/${directory}`;
  const list = await call(request, base + "/identity-providers"),
    provider = list.items[0];
  await call(request, `${base}/identity-providers/${provider.id}/secret`, {
    expected_revision: provider.revision,
    secret: "fixture-provider-secret",
  });
  await call(
    request,
    `${base}/identity-providers/${provider.id}`,
    { expected_revision: provider.revision + 1, name: provider.name, enabled: true },
    admin,
    "PATCH",
  );
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  await page.goto(`${ui}/identity-directories/${directory}/login`);
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(`${ui}/identity-directories/${directory}/account/linked-identities`);
  await page.getByRole("button", { name: `Link ${provider.name}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: "Solo Founder", exact: true })).toBeVisible();
  await page.goto(`${ui}/identity-directories/${directory}/account/linked-identities`);
  await page.getByRole("link", { name: "Remove", exact: true }).click();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Solo Founder", exact: true })).toBeVisible();
  await ctx.close();
  const denied = await browser.newContext({ javaScriptEnabled: false }),
    denyPage = await denied.newPage();
  let state = "";
  await denyPage.route(process.env.CUSTOMER_UI_TEST_PROVIDER! + "/authorize?**", async (route) => {
    state = new URL(route.request().url()).searchParams.get("state")!;
    await route.fulfill({ contentType: "text/html", body: "<h1>Provider declined</h1>" });
  });
  await denyPage.goto(`${ui}/identity-directories/${directory}/login`);
  await denyPage.getByRole("button", { name: `Continue with ${provider.name}` }).click();
  await expect(denyPage.getByRole("heading", { name: "Provider declined" })).toBeVisible();
  await denyPage.goto(
    `${ui}/v1/identity-directories/${directory}/auth/external/${provider.id}/callback?${new URLSearchParams({ state, error: "access_denied" })}`,
  );
  await expect(denyPage).toHaveURL(/\/login$/);
  expect(
    (await denied.cookies()).some(
      (c) => c.name.startsWith("customer_flow_") || c.name.startsWith("customer_external_"),
    ),
  ).toBe(false);
  await denied.close();
});
test("session revocation, one-time credentials, stale revisions and responsive themes", async ({
  browser,
  request,
}) => {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } }),
    page = await ctx.newPage();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const base = `/v1/admin/identity-directories/${directory}`,
    clients = await call(request, base + "/clients"),
    client = clients.items.find((v: { name: string }) => v.name === "Independent RP");
  await page.goto(`${ui}/admin/identity-directories/${directory}/clients/${client.id}`);
  await page.getByRole("link", { name: "Rotate client secret", exact: true }).click();
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Save your new client secret" })).toBeVisible();
  const secret = await page.locator("pre").textContent();
  expect(secret?.length).toBeGreaterThan(20);
  expect(await page.locator("script").count()).toBe(0);
  await page.goto(`${ui}/admin/identity-directories/${directory}/clients/${client.id}`);
  expect(await page.content()).not.toContain(secret!);
  await page.getByLabel("Appearance", { exact: true }).selectOption("dark");
  await page.getByLabel("Accent", { exact: true }).selectOption("indigo");
  await page.getByRole("button", { name: "Apply theme" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("html")).toHaveAttribute("data-palette", "indigo");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.goto(`${ui}/admin/identity-directories/${directory}/groups`);
  await page
    .locator("article")
    .filter({ hasText: "Engineering" })
    .getByText("View details")
    .click();
  const heading = page.locator("main h1");
  await expect(heading).toHaveText("Engineering");
  const groups = await call(request, base + "/groups"),
    group = groups.items.find((v: { name: string }) => v.name === "Engineering");
  await call(
    request,
    `${base}/groups/${group.id}`,
    { expected_revision: group.revision, name: "Changed elsewhere", status: "active" },
    admin,
    "PATCH",
  );
  await page.locator("summary").filter({ hasText: "Save changes" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Stale edit");
  await page.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("changed");
  await ctx.close();
  const customer = await browser.newContext(),
    account = await customer.newPage();
  await account.goto(`${ui}/identity-directories/${directory}/login`);
  await account.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await account.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await account.getByRole("button", { name: "Continue", exact: true }).click();
  const users = await call(request, base + "/users"),
    solo = users.items.find((v: { identifier: string }) => v.identifier === "solo@example.test");
  await call(request, `${base}/users/${solo.id}/sessions/revoke`, {
    expected_revision: solo.revision,
  });
  await account.reload();
  await expect(account).toHaveURL(/\/login$/);
  expect((await customer.cookies()).some((c) => c.name === `customer_ui_${directory}`)).toBe(false);
  await customer.close();
});

test("organization invitation survives login, rejects wrong recipient, and ownership changes immediately", async ({
  browser,
  request,
}) => {
  const links: string[] = await (
    await request.get(control + "/mail?recipient=future@example.test")
  ).json();
  const invite = links.find((v) => v.includes("organization_invitation"))!;
  expect(invite).toBeTruthy();
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  await page.goto(invite);
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page).toHaveURL(/organization_invitation$/);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
  await ctx.close();
  const member = await browser.newContext({ javaScriptEnabled: false }),
    accepted = await member.newPage();
  await accepted.goto(`${ui}/identity-directories/${directory}/signup`);
  await accepted.getByLabel("Display name", { exact: true }).fill("Future Member");
  await accepted.getByLabel("Identifier", { exact: true }).fill("future@example.test");
  await accepted.getByLabel("Password", { exact: true }).fill("future fixture password");
  await accepted.getByRole("button", { name: "Continue", exact: true }).click();
  let activation: string | undefined;
  await expect
    .poll(
      async () => {
        const mail: string[] = await (
          await request.get(control + "/mail?recipient=future@example.test")
        ).json();
        activation = mail.find((v) => v.includes("/activation"));
        return !!activation;
      },
      { timeout: 15000 },
    )
    .toBe(true);
  await accepted.goto(activation!);
  await accepted.getByRole("button", { name: "Continue", exact: true }).click();
  await accepted.goto(invite);
  await expect(accepted).toHaveURL(/\/login$/);
  await accepted.getByLabel("Identifier", { exact: true }).fill("future@example.test");
  await accepted.getByLabel("Password", { exact: true }).fill("future fixture password");
  await accepted.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(accepted).toHaveURL(/organization_invitation$/);
  const base = `/v1/admin/identity-directories/${directory}`,
    orgs = await call(request, base + "/organizations"),
    org = orgs.items.find((o: { name: string }) => o.name === "Founders");
  expect((await call(request, `${base}/organizations/${org.id}/members`)).items.length).toBe(1);
  await accepted.getByRole("button", { name: "Continue", exact: true }).click();
  expect((await call(request, `${base}/organizations/${org.id}/members`)).items.length).toBe(2);
  await accepted.goto(`${ui}/identity-directories/${directory}/organizations/${org.id}`);
  await expect(accepted.locator("summary").filter({ hasText: "Transfer Ownership" })).toHaveCount(
    0,
  );
  await accepted.goto(invite);
  await accepted.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(accepted.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
  await member.close();
  const owner = await browser.newContext(),
    pageOwner = await owner.newPage();
  const ownerResponses: string[] = [];
  pageOwner.on("response", (r) => {
    if (r.request().isNavigationRequest())
      ownerResponses.push(`${r.status()} ${new URL(r.url()).pathname}`);
  });
  await pageOwner.goto(`${ui}/identity-directories/${directory}/login`);
  await pageOwner.getByLabel("Identifier", { exact: true }).fill("solo@example.test");
  await pageOwner.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await pageOwner.getByRole("button", { name: "Continue", exact: true }).click();
  try {
    await expect(pageOwner).toHaveURL(new RegExp(`${directory}/account$`));
  } catch (error) {
    console.log({ ownerResponses, cookies: (await owner.cookies()).map((c) => c.name) });
    throw error;
  }
  const users = await call(request, base + "/users"),
    future = users.items.find(
      (u: { identifier: string }) => u.identifier === "future@example.test",
    );
  await pageOwner.goto(`${ui}/identity-directories/${directory}/organizations/${org.id}`);
  await pageOwner.locator("summary").filter({ hasText: "Transfer Ownership" }).click();
  await pageOwner.getByLabel("New owner id", { exact: true }).fill(future.id);
  await pageOwner.getByRole("button", { name: "Transfer Ownership", exact: true }).click();
  await expect(pageOwner.locator("summary").filter({ hasText: "Transfer Ownership" })).toHaveCount(
    0,
  );
  await owner.close();
});

test("all themes, keyboard navigation, concurrent SSR and restricted signup", async ({
  browser,
  request,
}) => {
  const owner = await browser.newContext({ viewport: { width: 390, height: 844 } }),
    page = await owner.newPage();
  await page.goto(ui + "/admin/login");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Identifier", { exact: true })).toBeFocused();
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  for (const mode of ["light", "dark"])
    for (const palette of ["emerald", "indigo", "amber", "slate"]) {
      await page.getByLabel("Appearance", { exact: true }).selectOption(mode);
      await page.getByLabel("Accent", { exact: true }).selectOption(palette);
      await page.getByRole("button", { name: "Apply theme" }).click();
      await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
      await expect(page.locator("html")).toHaveAttribute("data-palette", palette);
      const contrast = await page.locator("main").evaluate((element) => {
        const canvas = document.createElement("canvas"),
          context = canvas.getContext("2d")!;
        const luminance = (color: string) => {
          context.fillStyle = color;
          context.fillRect(0, 0, 1, 1);
          const rgb = [...context.getImageData(0, 0, 1, 1).data].slice(0, 3).map((value) => {
            const c = value / 255;
            return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
          });
          return rgb[0] * 0.2126 + rgb[1] * 0.7152 + rgb[2] * 0.0722;
        };
        const style = getComputedStyle(element),
          foreground = luminance(style.color),
          background = luminance(getComputedStyle(document.body).backgroundColor);
        return (
          (Math.max(foreground, background) + 0.05) / (Math.min(foreground, background) + 0.05)
        );
      });
      expect(contrast).toBeGreaterThanOrEqual(4.5);
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);
    }
  const outsider = await browser.newContext();
  const responses = await Promise.all([
    owner.request.get(ui + "/admin/account"),
    outsider.request.get(ui + "/admin/account"),
  ]);
  expect(await responses[0].text()).not.toContain("Administrator sign in");
  expect(await responses[1].text()).toContain("Administrator sign in");
  await outsider.close();
  const settings = await call(request, `/v1/admin/identity-directories/${other}/settings`);
  await call(
    request,
    `/v1/admin/identity-directories/${other}/settings`,
    { expected_revision: settings.revision, signup_policy: "invite_only" },
    admin,
    "PUT",
  );
  await page.goto(`${ui}/identity-directories/${other}/signup`);
  await expect(page.getByRole("heading", { name: "Signup unavailable" })).toBeVisible();
  await owner.close();
});

test("external callback rejects a different browser and replay without canceling the original flow", async ({
  browser,
  request,
}) => {
  const providers = await call(
      request,
      `/v1/admin/identity-directories/${directory}/identity-providers`,
    ),
    provider = providers.items.find((p: { name: string }) => p.name === "Fixture Provider");
  const original = await browser.newContext({ javaScriptEnabled: false }),
    page = await original.newPage();
  let state = "";
  await page.route(process.env.CUSTOMER_UI_TEST_PROVIDER! + "/authorize**", async (route) => {
    state = new URL(route.request().url()).searchParams.get("state")!;
    await route.fulfill({ contentType: "text/html", body: "<h1>Paused provider</h1>" });
  });
  await page.goto(`${ui}/identity-directories/${directory}/login`);
  await page.getByRole("button", { name: `Continue with ${provider.name}` }).click();
  await expect(page.getByRole("heading", { name: "Paused provider" })).toBeVisible();
  const callback = `${ui}/v1/identity-directories/${directory}/auth/external/${provider.id}/callback?${new URLSearchParams({ state, error: "access_denied" })}`;
  const otherBrowser = await browser.newContext({ javaScriptEnabled: false });
  await otherBrowser.addCookies(
    (await original.cookies()).filter((c) => c.name !== "customer_ui_browser"),
  );
  const outsider = await otherBrowser.newPage();
  await outsider.goto(callback);
  await expect(outsider).toHaveURL(/\/login$/);
  expect((await otherBrowser.cookies()).some((c) => c.name === `customer_ui_${directory}`)).toBe(
    false,
  );
  await otherBrowser.close();
  await page.goto(callback);
  await expect(page).toHaveURL(/\/login$/);
  expect((await original.cookies()).some((c) => c.name.startsWith("customer_flow_"))).toBe(false);
  await page.goto(callback);
  await expect(page).toHaveURL(/\/login$/);
  expect((await original.cookies()).some((c) => c.name === `customer_ui_${directory}`)).toBe(false);
  await original.close();
});

test("native customer invitation and administrator recovery use exact email paths without hydration", async ({
  browser,
  request,
}) => {
  await call(request, `/v1/admin/identity-directories/${directory}/users/invitations`, {
    display_name: "Invited Customer",
    identifier: "invited@example.test",
  });
  let invitation: string | undefined;
  await expect
    .poll(
      async () => {
        const links: string[] = await (
          await request.get(control + "/mail?recipient=invited@example.test")
        ).json();
        invitation = links.find((v) => v.includes("/invitation?"));
        return !!invitation;
      },
      { timeout: 15000 },
    )
    .toBe(true);
  const context = await browser.newContext({ javaScriptEnabled: false }),
    page = await context.newPage();
  await page.goto(invitation!);
  await expect(page).not.toHaveURL(/token=/);
  expect(await page.locator("script").count()).toBe(0);
  await page.getByLabel("Password", { exact: true }).fill("invited fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  await page.goto(invitation!);
  await page.getByLabel("Password", { exact: true }).fill("invited fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
  await page.goto(ui + "/admin/recovery");
  await page.getByLabel("Identifier", { exact: true }).fill("delegate@example.test");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  let recovery: string | undefined;
  await expect
    .poll(
      async () => {
        const links: string[] = await (
          await request.get(control + "/mail?recipient=delegate@example.test")
        ).json();
        recovery = links.find((v) => v.includes("/administrator_recovery?"));
        return !!recovery;
      },
      { timeout: 15000 },
    )
    .toBe(true);
  await page.goto(recovery!);
  await expect(page).not.toHaveURL(/token=/);
  await page.getByLabel("New password", { exact: true }).fill("recovered delegate password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("delegate@example.test");
  await page.getByLabel("Password", { exact: true }).fill("recovered delegate password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page).toHaveURL(/admin\/identity-directories$/);
  await context.close();
});

test("organization-bound hosted consent preserves context, denies consent and rejects nonmembers", async ({
  browser,
  request,
}) => {
  const rp = process.env.CUSTOMER_UI_TEST_RP!,
    base = `/v1/admin/identity-directories/${directory}`;
  const orgs = await call(request, base + "/organizations"),
    org = orgs.items.find((o: { name: string }) => o.name === "Founders");
  const client = await call(request, base + "/clients", {
    name: "Organization RP",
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
  const secret = await call(request, `${base}/clients/${client.id}/secret`, {
    expected_revision: client.revision,
  });
  const users = await call(request, base + "/users");
  for (const identifier of ["solo@example.test", "invited@example.test"]) {
    const user = users.items.find((u: { identifier: string }) => u.identifier === identifier);
    await call(request, `${base}/clients/${client.id}/users`, { subject_id: user.id });
  }
  await request.post(control, {
    data: { client: client.id, secret: secret.client_secret, organization_id: org.id },
  });
  for (const mode of ["approve", "deny", "nonmember"]) {
    const ctx = await browser.newContext({ javaScriptEnabled: false }),
      page = await ctx.newPage();
    let denied = false;
    if (mode === "deny")
      await page.route(rp + "/callback**", async (route) => {
        denied = new URL(route.request().url()).searchParams.get("error") === "access_denied";
        await route.fulfill({ contentType: "text/html", body: "<h1>Access denied</h1>" });
      });
    await page.goto(rp + "/start");
    await expect(page).toHaveURL(/\/login$/);
    await page
      .getByLabel("Identifier", { exact: true })
      .fill(mode === "nonmember" ? "invited@example.test" : "solo@example.test");
    await page
      .getByLabel("Password", { exact: true })
      .fill(mode === "nonmember" ? "invited fixture password" : "replacement fixture password");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await expect(page.getByText(`Organization: ${org.id}`, { exact: true })).toBeVisible();
    await page
      .getByRole("button", { name: mode === "deny" ? "Deny" : "Allow access", exact: true })
      .click();
    if (mode === "approve")
      await expect(page.getByRole("heading", { name: "Signed in", exact: true })).toBeVisible();
    else if (mode === "deny") {
      await expect(page.getByRole("heading", { name: "Access denied" })).toBeVisible();
      expect(denied).toBe(true);
    } else
      await expect(page.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
    await ctx.close();
  }
});

test("a delayed directory document cannot replace the new context and browser storage has no credentials", async ({
  browser,
}) => {
  const ctx = await browser.newContext(),
    page = await ctx.newPage();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page).toHaveURL(/admin\/identity-directories$/);
  let release!: () => void, seen!: () => void;
  const gate = new Promise<void>((resolve) => {
      release = resolve;
    }),
    intercepted = new Promise<void>((resolve) => {
      seen = resolve;
    });
  await page.route(`${ui}/admin/identity-directories/${directory}/groups`, async (route) => {
    seen();
    await gate;
    await route.continue().catch(() => {});
  });
  const old = page.goto(`${ui}/admin/identity-directories/${directory}/groups`).catch(() => null);
  await intercepted;
  await page.goto(`${ui}/admin/identity-directories/${other}`);
  release();
  await old;
  await expect(page.locator("main h1")).toHaveText("Separate directory");
  await expect(page.getByText("Engineering", { exact: true })).toHaveCount(0);
  const storage = await page.evaluate(() => ({
    local: Object.entries(localStorage),
    session: Object.entries(sessionStorage),
    cookies: document.cookie,
  }));
  expect(JSON.stringify(storage)).not.toMatch(
    /customer_ui_admin|access_token|fixture owner password/,
  );
  await ctx.close();
});

test("native login reports real rate limiting without revealing account existence", async ({
  browser,
}) => {
  // Keep the real fixed-window boundary out of this deterministic assertion.
  await expect
    .poll(
      () => {
        const second = Date.now() % 60000;
        return second > 1000 && second < 45000;
      },
      { timeout: 20000 },
    )
    .toBe(true);
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  for (let i = 0; i < 11; i++) {
    await page.goto(`${ui}/identity-directories/${directory}/login`);
    await page.getByLabel("Identifier", { exact: true }).fill("rate-limited@example.test");
    await page.getByLabel("Password", { exact: true }).fill("invalid fixture password");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
  }
  await expect(page.getByText("Too many attempts. Please wait before trying again.")).toBeVisible();
  expect(await page.content()).not.toContain("rate-limited@example.test");
  await ctx.close();
});

test("native verification resend and purpose-bound verification activate a pending customer", async ({
  browser,
  request,
}) => {
  const ctx = await browser.newContext({ javaScriptEnabled: false }),
    page = await ctx.newPage();
  await page.goto(`${ui}/identity-directories/${directory}/signup`);
  await page.getByLabel("Display name", { exact: true }).fill("Verified Customer");
  await page.getByLabel("Identifier", { exact: true }).fill("verify@example.test");
  await page.getByLabel("Password", { exact: true }).fill("verification fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  let activation: string | undefined;
  await expect
    .poll(
      async () => {
        const links: string[] = await (
          await request.get(control + "/mail?recipient=verify@example.test")
        ).json();
        activation = links.find((v) => v.includes("/activation?"));
        return !!activation;
      },
      { timeout: 15000 },
    )
    .toBe(true);
  await page.goto(activation!.replace("/activation?", "/verification?"));
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
  await page.goto(`${ui}/identity-directories/${directory}/verification-resend`);
  await page.getByLabel("Identifier", { exact: true }).fill("verify@example.test");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  let verification: string | undefined;
  await expect
    .poll(
      async () => {
        const links: string[] = await (
          await request.get(control + "/mail?recipient=verify@example.test")
        ).json();
        verification = links.find((v) => v.includes("/verification?"));
        return !!verification;
      },
      { timeout: 15000 },
    )
    .toBe(true);
  await page.goto(verification!);
  await expect(page).not.toHaveURL(/token=/);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByText("Request completed", { exact: true })).toBeVisible();
  await page.goto(`${ui}/identity-directories/${directory}/login`);
  await page.getByLabel("Identifier", { exact: true }).fill("verify@example.test");
  await page.getByLabel("Password", { exact: true }).fill("verification fixture password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Verified Customer", exact: true })).toBeVisible();
  await ctx.close();
});
