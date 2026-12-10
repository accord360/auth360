import { test, expect, type Page, type APIRequestContext } from "@playwright/test";
const api = process.env.CUSTOMER_UI_TEST_API!,
  ui = process.env.CUSTOMER_UI_TEST_ORIGIN! + (process.env.CUSTOMER_UI_TEST_MOUNT ?? ""),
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
async function appearance(page: Page) {
  const menu = page.locator(".appearance-popover");
  if (!(await menu.isVisible()))
    await page.getByRole("button", { name: "Appearance and theme" }).click();
  return menu;
}
async function setAppearance(page: Page, mode: string, palette?: string) {
  const before = page.url();
  if ((await page.locator("html").getAttribute("data-theme")) !== mode) {
    const menu = await appearance(page);
    await menu.getByRole("switch", { name: "Dark mode" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
  }
  if (palette && (await page.locator("html").getAttribute("data-palette")) !== palette) {
    const menu = await appearance(page);
    await menu.getByLabel("Accent", { exact: true }).selectOption(palette);
    await expect(page.locator("html")).toHaveAttribute("data-palette", palette);
  }
  await expect(page).toHaveURL(before);
}
test.beforeAll(async ({ browser, request }) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(ui + "/admin/login");
  await expect(page.getByLabel("Identifier", { exact: true })).toHaveAttribute(
    "autocomplete",
    "username",
  );
  await expect(page.getByLabel("Password", { exact: true })).toHaveAttribute(
    "autocomplete",
    "current-password",
  );
  await expect(page.locator("h1")).toHaveCSS("font-size", "30px");
  await expect(page).toHaveTitle("Administrator sign in · Customer Identity");
  await page.getByLabel("Identifier", { exact: true }).fill("OWNER@EXAMPLE.TEST");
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
test("directory lifecycle controls disable, enable and permanently retire", async ({
  page,
  request,
}) => {
  const created = await call(request, "/v1/admin/identity-directories", {
    name: "Lifecycle browser",
  });
  const path = `/admin/identity-directories/${created.id}`;
  await page.goto("/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(path);
  for (const [label, status, revision] of [
    ["Disable directory", "disabled", 2],
    ["Enable directory", "active", 3],
    ["Retire directory", "retired", 4],
  ] as const) {
    await page.getByRole("button", { name: label, exact: true }).click();
    const dialog = page.getByRole("dialog");
    if (status === "retired") {
      await expect(dialog).toContainText("This cannot be undone");
      await expect(dialog).toContainText("Use Disable directory");
    }
    await dialog.getByRole("button", { name: label, exact: true }).click();
    await expect(dialog).not.toBeVisible();
    await expect(page.locator(".overview-summary")).toContainText(status);
    const saved = await call(request, `/v1/admin/identity-directories/${created.id}`);
    expect(saved.status).toBe(status);
    expect(saved.revision).toBe(revision);
    await page.reload();
  }
  await expect(page.getByText("Directory permanently retired", { exact: true })).toBeVisible();
  for (const name of [
    "Enable directory",
    "Disable directory",
    "Retire directory",
    "Edit directory",
  ])
    await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
  const rejected = await request.post(`${api}/v1/admin/identity-directories/${created.id}/enable`, {
    headers: { Authorization: `Bearer ${admin}` },
    data: { expected_revision: 4 },
  });
  expect(rejected.status()).toBe(409);
});
test("administrator SSR, directory detail, editable forms and permission boundaries", async ({
  page,
}) => {
  await page.goto("/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "Acme Customers View details", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Acme Customers View details", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Acme Customers", exact: true })).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Open customer login", exact: true }),
  ).toHaveAttribute("href", `/identity-directories/${directory}/login`);
  await expect(
    page.getByText("No signing keys configured. Stage a key, then activate it.", { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText(
      "No applications registered. Register and enable an application to use this directory.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Review signing keys", exact: true }),
  ).toHaveAttribute("href", `/admin/identity-directories/${directory}/signing-keys`);
  await expect(
    page.getByRole("link", { name: "Review applications", exact: true }),
  ).toHaveAttribute("href", `/admin/identity-directories/${directory}/clients`);
  await page.screenshot({ path: "/tmp/customer-readiness-guidance.png", fullPage: true });
  const scopeLink = page
    .getByRole("navigation", { name: "Main navigation" })
    .getByRole("link", { name: "Scope catalog", exact: true });
  await scopeLink.click();
  await expect(page).toHaveURL(new RegExp(`${directory}/scope-catalog$`));
  await expect(scopeLink).toBeVisible();
  await page.reload();
  await expect(scopeLink).toBeVisible();
  await page
    .getByRole("navigation", { name: "Main navigation" })
    .getByRole("link", { name: "Overview", exact: true })
    .click();
  const guide = page.locator(".auth-testing-guide");
  await guide.locator("summary").focus();
  await page.keyboard.press("Enter");
  await expect(guide.getByRole("heading", { name: "Try customer sign-in" })).toBeVisible();
  await expect(guide).toContainText("Open signup is enabled");
  await expect(guide.getByRole("link", { name: "Open test customer login" })).toHaveAttribute(
    "href",
    `/identity-directories/${directory}/login`,
  );
  await page.screenshot({ path: "/tmp/customer-auth-guide-desktop.png", fullPage: true });
  await setAppearance(page, "dark");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.goto(ui + "/admin/identity-directories/" + directory);
  await page.locator(".auth-testing-guide summary").click();
  await page.screenshot({ path: "/tmp/customer-auth-guide-dark.png", fullPage: true });
  await setAppearance(page, "light");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.goto(ui + "/admin/identity-directories/" + directory);
  await page.locator(".auth-testing-guide summary").click();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "/tmp/customer-auth-guide-mobile.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await guide.locator("summary").click();
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.screenshot({ path: "/tmp/customer-console-overview.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "/tmp/customer-console-mobile.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.screenshot({ path: "/tmp/customer-console-mobile-menu.png", fullPage: true });
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Open navigation" })).toBeFocused();
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto(ui + "/admin/identity-directories");
  await page.getByLabel("Filter loaded results").fill("does-not-exist");
  await expect(page.getByRole("heading", { name: "No matching results" })).toBeVisible();
  await page.getByRole("button", { name: "Clear search", exact: true }).click();
  await expect(page.getByLabel("Filter loaded results")).toHaveValue("");
  await expect(page.getByRole("link", { name: "Register application" })).toHaveCount(0);
  await page.screenshot({ path: "/tmp/customer-console-directories.png", fullPage: true });
  await page.getByRole("link", { name: "Create directory", exact: true }).click();
  await expect(page).toHaveURL(/action=create/);
  await page.reload();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByRole("button", { name: "Create directory", exact: true }).click();
  await expect(page.locator('[data-invalid="true"]').first()).toBeVisible();
  await page.getByRole("link", { name: "Cancel", exact: true }).click();
  await expect(page).not.toHaveURL(/action=/);
  await page.goto(`${ui}/admin/identity-directories/${directory}/groups`);

  await page.getByRole("link", { name: "Create group", exact: true }).click();
  await page.getByLabel("Name", { exact: true }).fill("Engineering");
  await page.getByRole("button", { name: "Create group", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "Engineering View details", exact: true }),
  ).toBeVisible();
});
test("native signup, activation, customer login and isolated account", async ({
  browser,
  request,
}) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(`${ui}/identity-directories/${directory}/signup`);
  await page.getByLabel("Display name", { exact: true }).fill("Solo Founder");
  await page.getByLabel("Email address", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Create account", exact: true }).click();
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
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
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
  await expect(page.locator("main h1")).toHaveText("Administrators");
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
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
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
  await page.getByRole("button", { name: "Invite member", exact: true }).click();
  await page.getByLabel("Email address", { exact: true }).fill("future@example.test");
  await page.getByLabel("Organization role", { exact: true }).selectOption("member");
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Invite member", exact: true })
    .click();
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
  const staged = keys.items[0] ?? (await call(request, base + "/signing-keys", {}));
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
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Independent RP wants access to your account" }),
  ).toBeVisible();
  const approvingAccount = page.getByRole("region", { name: "Signed-in customer" });
  await expect(approvingAccount.getByText("Solo Founder", { exact: true })).toBeVisible();
  await expect(approvingAccount.getByText("solo@example.test", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Use a different account", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`${directory}/login`));
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("customer fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(approvingAccount.getByText("solo@example.test", { exact: true })).toBeVisible();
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
  await expect(page.locator("main h1")).toHaveText("Groups");
  await expect(page.getByRole("button", { name: "Create group", exact: true })).toHaveCount(0);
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
  await page.getByLabel("Email address", { exact: true }).fill("solo@example.test");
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
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.goto(`${ui}/identity-directories/${directory}/account/linked-identities`);
  await page.getByRole("button", { name: `Link ${provider.name}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: "Solo Founder", exact: true })).toBeVisible();
  await page.goto(`${ui}/identity-directories/${directory}/account/linked-identities`);
  await page.getByRole("link", { name: "Disconnect", exact: true }).click();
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
    `${ui}/v1/identity-directories/${directory}/auth/external/${provider.id}/callback?${new URLSearchParams({ state, error: "access_denied", error_description: "upstream-secret-canary" })}`,
  );
  await expect(denyPage).toHaveURL(/\/login\?external_error=cancelled$/);
  await expect(denyPage.getByRole("alert")).toContainText("cancelled or declined");
  expect(await denyPage.content()).not.toContain("upstream-secret-canary");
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
  await setAppearance(page, "dark", "indigo");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("html")).toHaveAttribute("data-palette", "indigo");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.goto(`${ui}/admin/identity-directories/${directory}/groups`);
  await page.getByRole("link", { name: "Engineering View details", exact: true }).click();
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
  await page.getByRole("button", { name: "Edit group", exact: true }).click();
  await page.getByLabel("Name", { exact: true }).fill("Stale edit");
  await page.getByRole("dialog").getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("changed");
  await ctx.close();
  const customer = await browser.newContext(),
    account = await customer.newPage();
  await account.goto(`${ui}/identity-directories/${directory}/login`);
  await account.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await account.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await account.getByRole("button", { name: "Sign in", exact: true }).click();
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
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/organization_invitation$/);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Unable to complete request" })).toBeVisible();
  await ctx.close();
  const member = await browser.newContext({ javaScriptEnabled: false }),
    accepted = await member.newPage();
  await accepted.goto(`${ui}/identity-directories/${directory}/signup`);
  await accepted.getByLabel("Display name", { exact: true }).fill("Future Member");
  await accepted.getByLabel("Email address", { exact: true }).fill("future@example.test");
  await accepted.getByLabel("Password", { exact: true }).fill("future fixture password");
  await accepted.getByRole("button", { name: "Create account", exact: true }).click();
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
  await accepted
    .getByLabel("Email address or username", { exact: true })
    .fill("future@example.test");
  await accepted.getByLabel("Password", { exact: true }).fill("future fixture password");
  await accepted.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(accepted).toHaveURL(/organization_invitation$/);
  const base = `/v1/admin/identity-directories/${directory}`,
    orgs = await call(request, base + "/organizations"),
    org = orgs.items.find((o: { name: string }) => o.name === "Founders");
  expect((await call(request, `${base}/organizations/${org.id}/members`)).items.length).toBe(1);
  await accepted.getByRole("button", { name: "Continue", exact: true }).click();
  expect((await call(request, `${base}/organizations/${org.id}/members`)).items.length).toBe(2);
  await accepted.goto(`${ui}/identity-directories/${directory}/organizations/${org.id}`);
  await expect(
    accepted.getByRole("button", { name: "Transfer ownership", exact: true }),
  ).toHaveCount(0);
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
  await pageOwner
    .getByLabel("Email address or username", { exact: true })
    .fill("solo@example.test");
  await pageOwner.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await pageOwner.getByRole("button", { name: "Sign in", exact: true }).click();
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
  await pageOwner.getByRole("button", { name: "Transfer ownership", exact: true }).click();
  await pageOwner.getByLabel("New owner customer ID", { exact: true }).fill(future.id);
  await pageOwner
    .getByRole("dialog")
    .getByRole("button", { name: "Transfer ownership", exact: true })
    .click();
  await expect(
    pageOwner.getByRole("button", { name: "Transfer ownership", exact: true }),
  ).toHaveCount(0);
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
  await expect(page.getByLabel("Identifier", { exact: true })).toBeFocused();
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  for (const mode of ["light", "dark"])
    for (const palette of ["emerald", "indigo", "amber", "slate"]) {
      await setAppearance(page, mode, palette);
      await expect(page.locator("html")).toHaveAttribute("data-theme", mode);
      await expect(page.locator("html")).toHaveAttribute("data-palette", palette);
      await page.screenshot({
        path: `/tmp/customer-console-${mode}-${palette}.png`,
        fullPage: true,
      });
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
  await expect(outsider).toHaveURL(/\/login\?external_error=invalid$/);
  await expect(outsider.getByRole("alert")).toContainText("invalid or has expired");
  expect((await otherBrowser.cookies()).some((c) => c.name === `customer_ui_${directory}`)).toBe(
    false,
  );
  await otherBrowser.close();
  await page.goto(callback);
  await expect(page).toHaveURL(/\/login\?external_error=cancelled$/);
  expect((await original.cookies()).some((c) => c.name.startsWith("customer_flow_"))).toBe(false);
  await page.goto(callback);
  await expect(page).toHaveURL(/\/login\?external_error=invalid$/);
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
  expect(await page.locator("script").count()).toBe(1);
  expect(await page.locator("script").textContent()).toContain("data-secret-toggle");
  await expect(page.getByRole("button", { name: "Show password", exact: true })).not.toBeVisible();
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
      .getByLabel("Email address or username", { exact: true })
      .fill(mode === "nonmember" ? "invited@example.test" : "solo@example.test");
    await page
      .getByLabel("Password", { exact: true })
      .fill(mode === "nonmember" ? "invited fixture password" : "replacement fixture password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByText(`Organization: ${org.id}`, { exact: true })).toBeVisible();
    await page
      .getByRole("button", { name: mode === "deny" ? "Cancel" : "Allow access", exact: true })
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
    await page
      .getByLabel("Email address or username", { exact: true })
      .fill("rate-limited@example.test");
    await page.getByLabel("Password", { exact: true }).fill("invalid fixture password");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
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
  await page.getByLabel("Email address", { exact: true }).fill("verify@example.test");
  await page.getByLabel("Password", { exact: true }).fill("verification fixture password");
  await page.getByRole("button", { name: "Create account", exact: true }).click();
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
  await page.getByLabel("Email address", { exact: true }).fill("verify@example.test");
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
  await page.getByLabel("Email address or username", { exact: true }).fill("verify@example.test");
  await page.getByLabel("Password", { exact: true }).fill("verification fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Verified Customer", exact: true })).toBeVisible();
  await ctx.close();
});

test("guided application registration, confirmation and safe integration details", async ({
  page,
  request,
}) => {
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const path = `/admin/identity-directories/${other}/clients`;
  await page.goto(ui + path);
  await page.getByRole("link", { name: "Register application", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Register application", exact: true }).first(),
  ).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("Customer Portal");
  await page.getByLabel("Application credentials", { exact: true }).selectOption("none");
  await expect(page.getByLabel("Require PKCE", { exact: true }).locator("option")).toHaveText([
    "Yes",
  ]);
  await page.getByLabel("Enabled", { exact: true }).selectOption("true");
  await page.getByLabel("Customer sign-in", { exact: true }).selectOption("true");
  await page
    .getByLabel("Redirect URLs", { exact: true })
    .fill("https://portal.example.test/callback");
  await page.screenshot({ path: "/tmp/customer-console-application-form.png", fullPage: true });
  await page.getByRole("button", { name: "Register application", exact: true }).click();
  await expect(page).toHaveURL(ui + path);
  await page.getByRole("link", { name: "Customer Portal View details", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Application configuration" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Protocol readiness" })).toBeVisible();
  await page.getByRole("button", { name: "Retire application", exact: true }).click();
  await expect(page.getByRole("dialog")).toContainText("Customer Portal");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Retire application", exact: true })).toBeFocused();
  const response = await call(request, `/v1/admin/identity-directories/${other}/clients`);
  expect(response.items.find((v: { name: string }) => v.name === "Customer Portal").enabled).toBe(
    true,
  );
});

test("fixed-choice settings persist and other forms expose supported dropdowns", async ({
  page,
  request,
}) => {
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const id = (await call(request, "/v1/admin/identity-directories", { name: "Form choices" })).id;
  const path = `/admin/identity-directories/${id}`;
  await page.goto(ui + path + "/settings");
  await page.getByRole("button", { name: "Edit directory settings", exact: true }).click();
  const dialog = page.getByRole("dialog");
  const policy = dialog.getByRole("combobox", { name: "Signup policy", exact: true });
  await expect(policy).toHaveValue("closed");
  await expect(policy.locator("option")).toHaveText([
    "Choose…",
    "Open signup",
    "Invitation only",
    "Closed",
  ]);
  await policy.selectOption("invite_only");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).not.toBeVisible();
  expect((await call(request, `/v1/admin/identity-directories/${id}/settings`)).signup_policy).toBe(
    "invite_only",
  );
  await page.getByRole("button", { name: "Edit directory settings", exact: true }).click();
  await expect(policy).toHaveValue("invite_only");
  await page.screenshot({ path: "/tmp/customer-form-signup-policy.png" });
  await page.keyboard.press("Escape");
  await page.goto(ui + path + "/identity-providers?action=provider_create");
  await expect(
    page.getByRole("combobox", { name: "Provider type", exact: true }).locator("option"),
  ).toHaveText(["Choose…", "Google", "Microsoft", "OpenID Connect (OIDC)"]);
  await page.goto(ui + path + "/clients?action=admin_client_create");
  await page
    .getByRole("listbox", { name: "Identity scopes", exact: true })
    .selectOption(["openid", "email"]);
  await expect(page.getByRole("listbox", { name: "Identity scopes", exact: true })).toHaveValues([
    "openid",
    "email",
  ]);
});

test("guided provider setup saves a native secret and completes customer sign-in", async ({
  page,
  browser,
  request,
}) => {
  const dir = (await call(request, "/v1/admin/identity-directories", { name: "Guided provider" }))
    .id;
  await page.goto(ui + "/admin/login");
  await expect(page.locator('link[rel="icon"]')).toHaveAttribute("href", "/favicon.svg");
  expect((await request.get(ui + "/favicon.svg")).ok()).toBe(true);
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const collection = `/admin/identity-directories/${dir}/identity-providers`;
  await page.goto(ui + collection + "?action=provider_create");
  await expect(page).toHaveTitle("Add identity provider · Guided provider · Customer Identity");
  await page.getByLabel("Provider type", { exact: true }).selectOption("google");
  await expect(page.getByLabel("Provider registration instructions")).toContainText(
    "https://accounts.google.com",
  );
  await page.getByLabel("Provider type", { exact: true }).selectOption("microsoft");
  await expect(page.getByLabel("Provider registration instructions")).toContainText(
    "specific tenant UUID",
  );
  await page.getByLabel("Provider type", { exact: true }).selectOption("oidc");
  await page.getByLabel("Name", { exact: true }).fill("Guided OIDC");
  await page.getByLabel("Client ID", { exact: true }).fill("fixture-client");
  await page.getByLabel("Issuer URL", { exact: true }).fill(process.env.CUSTOMER_UI_TEST_PROVIDER!);
  await page.screenshot({ path: "/tmp/customer-provider-create.png", fullPage: true });
  await page.getByRole("button", { name: "Add identity provider", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Finish provider setup" })).toBeVisible();
  const detail = new URL(page.url()).pathname,
    id = detail.split("/").at(-1);
  await expect(page.locator(".provider-callback")).toContainText(
    `${ui}/v1/identity-directories/${dir}/auth/external/${id}/callback`,
  );
  await expect(page.getByText("Client secret not configured.", { exact: true })).toBeVisible();
  const publicOptions = await request.get(`${api}/v1/identity-directories/${dir}/auth/options`);
  expect((await publicOptions.json()).providers).toEqual([]);
  for (const theme of ["light", "dark"]) {
    const asset = await request.get(`${ui}/providers/google-signin-${theme}.png`);
    expect(asset.ok()).toBe(true);
    expect(asset.headers()["content-type"]).toContain("image/png");
  }
  const disabledLogin = await request.get(`${ui}/identity-directories/${dir}/login`);
  expect(await disabledLogin.text()).not.toContain("Continue with Guided OIDC");
  await page.getByRole("link", { name: "Add client secret", exact: true }).click();
  await expect(page).toHaveTitle("Set identity provider client secret · Customer Identity");
  expect(await page.locator("script").count()).toBe(1);
  await expect(page.getByLabel("Client secret", { exact: true })).toHaveAttribute(
    "type",
    "password",
  );
  await page.screenshot({ path: "/tmp/customer-provider-secret.png" });
  await page.getByLabel("Client secret", { exact: true }).fill("fixture-provider-secret");
  await page.getByRole("button", { name: "Show client secret", exact: true }).click();
  await expect(page.getByLabel("Client secret", { exact: true })).toHaveAttribute("type", "text");
  await expect(page.getByRole("button", { name: "Hide client secret" })).toHaveAttribute(
    "aria-pressed",
    "true",
  );
  await page.getByRole("button", { name: "Hide client secret", exact: true }).click();
  await expect(page.getByLabel("Client secret", { exact: true })).toHaveAttribute(
    "type",
    "password",
  );
  await expect(page.getByLabel("Client secret", { exact: true })).toHaveValue(
    "fixture-provider-secret",
  );
  await page.getByRole("button", { name: "Save client secret", exact: true }).click();
  await expect(page).toHaveURL(ui + detail);
  await expect(page.getByText("Client secret saved.", { exact: true })).toBeVisible();
  expect(await page.content()).not.toContain("fixture-provider-secret");
  await page.getByRole("link", { name: "Configure identity provider", exact: true }).click();
  await page.getByLabel("Enabled", { exact: true }).selectOption("true");
  await page.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(page).toHaveURL(ui + detail);
  await expect(page.getByText("Provider enabled.", { exact: true })).toBeVisible();
  const eligibleOptions = await request.get(`${api}/v1/identity-directories/${dir}/auth/options`);
  expect((await eligibleOptions.json()).providers).toEqual([
    { id, name: "Guided OIDC", kind: "oidc" },
  ]);
  await page.screenshot({ path: "/tmp/customer-provider-setup.png", fullPage: true });
  await appearance(page);
  await page.screenshot({ path: "/tmp/customer-appearance-controls.png" });
  await page.keyboard.press("Escape");
  await setAppearance(page, "dark", "indigo");
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "/tmp/customer-provider-mobile-dark.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.setViewportSize({ width: 1280, height: 720 });
  const context = await browser.newContext({ javaScriptEnabled: false });
  const customer = await context.newPage();
  await customer.goto(`${ui}/identity-directories/${dir}/login`);
  await customer.getByRole("button", { name: "Continue with Guided OIDC", exact: true }).click();
  await expect(customer).toHaveURL(/\/login\?external_error=rejected$/);
  await expect(customer.getByRole("alert")).toContainText("does not allow new accounts");
  expect((await context.cookies()).some((cookie) => cookie.name === `customer_ui_${dir}`)).toBe(
    false,
  );
  expect(await customer.content()).not.toContain("fixture-provider-secret");
  await customer.screenshot({ path: "/tmp/customer-external-error.png", fullPage: true });
  await call(
    request,
    `/v1/admin/identity-directories/${dir}/settings`,
    { expected_revision: 1, signup_policy: "open" },
    admin,
    "PUT",
  );
  await customer.goto(`${ui}/identity-directories/${dir}/signup`);
  await expect(
    customer.getByRole("heading", { name: "Create your Guided provider account" }),
  ).toBeVisible();
  await expect(customer.getByLabel("Email address", { exact: true })).toBeVisible();
  await expect(
    customer.getByText("The name shown on your profile.", { exact: true }),
  ).toBeVisible();
  await expect(
    customer.getByRole("link", { name: "Already have an account? Sign in" }),
  ).toBeVisible();
  expect(await customer.content()).not.toContain("Nonblank bounded");
  await customer.screenshot({ path: "/tmp/customer-signup-polished.png", fullPage: true });
  await customer.getByRole("button", { name: "Continue with Guided OIDC", exact: true }).click();
  await expect(
    customer.getByRole("heading", { name: "External Customer", exact: true }),
  ).toBeVisible();
  await context.close();

  await appearance(page);
  const csrf = await page
    .locator('.appearance-popover input[name="_csrf"]')
    .first()
    .getAttribute("value");
  const blocked = await page.request.post(ui + "/theme", {
    headers: { Origin: ui },
    maxRedirects: 0,
    form: {
      _csrf: csrf!,
      context: "admin",
      mode: "dark",
      palette: "indigo",
      return_to: "https://example.test/",
    },
  });
  expect(blocked.status()).toBe(400);
});

test("polished customer workspace edits profile, creates teams and manages sessions across themes", async ({
  page,
  request,
}) => {
  const base = `${ui}/identity-directories/${directory}`;
  await page.goto(base + "/login");
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.locator(".topbar-label")).toHaveText("My account");
  await expect(page.locator('a[href^="/admin"]')).toHaveCount(0);
  await page.getByRole("button", { name: "Edit profile", exact: true }).click();
  await page
    .getByRole("dialog")
    .getByLabel("Display name", { exact: true })
    .fill("Solo Founder Updated");
  await page.getByRole("dialog").getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Solo Founder Updated", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("status")).toContainText("Changes saved");
  await setAppearance(page, "light", "indigo");
  await page.screenshot({ path: "/tmp/customer-workspace-light.png", fullPage: true });
  await page
    .getByRole("navigation", { name: "Main navigation" })
    .getByRole("link", { name: "Organizations", exact: true })
    .click();
  const settings = await call(request, `/v1/admin/identity-directories/${directory}/settings`);
  await call(
    request,
    `/v1/admin/identity-directories/${directory}/settings`,
    {
      expected_revision: settings.revision,
      signup_policy: settings.signup_policy,
      allow_organization_creation: false,
    },
    admin,
    "PUT",
  );
  await page.reload();
  await expect(page.getByRole("button", { name: "Create organization", exact: true })).toHaveCount(
    0,
  );
  await expect(page.getByRole("heading", { name: "Join an organization" })).toBeVisible();
  await expect(page.getByText(/Ask an organization owner to invite you/)).toBeVisible();
  const login = await call(
    request,
    `/v1/identity-directories/${directory}/auth/login`,
    { identifier: "solo@example.test", password: "replacement fixture password" },
    "",
  );
  const denied = await request.post(`${api}/v1/identity-directories/${directory}/organizations`, {
    headers: { Authorization: `Bearer ${login.access_token}` },
    data: { name: "Policy denied" },
  });
  expect(denied.status()).toBe(403);
  const disabled = await call(request, `/v1/admin/identity-directories/${directory}/settings`);
  await call(
    request,
    `/v1/admin/identity-directories/${directory}/settings`,
    {
      expected_revision: disabled.revision,
      signup_policy: disabled.signup_policy,
      allow_organization_creation: true,
    },
    admin,
    "PUT",
  );
  await page.reload();
  await expect(page.getByRole("heading", { name: "Join an organization" })).toHaveCount(0);
  await page.getByRole("link", { name: "Create organization", exact: true }).click();
  await expect(page.getByLabel("Owner customer ID", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.getByLabel("Name", { exact: true }).fill("Customer workspace team");
  await page.getByRole("button", { name: "Create organization", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "Customer workspace team View details" }),
  ).toBeVisible();
  await page.getByPlaceholder("Filter loaded results…").fill("no-such-team");
  await expect(page.getByRole("heading", { name: "No matching results" })).toBeVisible();
  await page.getByRole("button", { name: "Clear search" }).click();
  await page.screenshot({ path: "/tmp/customer-organizations-light.png", fullPage: true });
  await page.goto(base + "/account/linked-identities");
  await expect(page.getByRole("heading", { name: "Connect a sign-in provider" })).toBeVisible();
  await page.screenshot({ path: "/tmp/customer-linked-identities-light.png", fullPage: true });
  await page.goto(base + "/account/security");
  await expect(page.getByRole("heading", { name: "Password", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Change password", exact: true })).toHaveAttribute(
    "href",
    /\/native\/customer_password/,
  );
  await setAppearance(page, "dark", "indigo");
  await page.screenshot({ path: "/tmp/customer-security-dark.png", fullPage: true });
  const extra = await call(
    request,
    `/v1/identity-directories/${directory}/auth/login`,
    { identifier: "solo@example.test", password: "replacement fixture password" },
    "",
  );
  const current = await call(
    request,
    `/v1/identity-directories/${directory}/me/session`,
    undefined,
    extra.access_token,
  );
  await page.goto(base + "/account/sessions");
  const row = page.getByRole("row").filter({ hasText: current.session_id });
  await row.getByRole("button", { name: "Revoke session" }).click();
  await expect(page.getByRole("dialog")).toContainText(current.session_id);
  await page.getByRole("dialog").getByRole("button", { name: "Revoke session" }).click();
  await expect(row).toContainText("revoked");
  await expect(row.getByRole("button", { name: "Revoke session" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Sessions", exact: true })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Open navigation" }).click();
  await expect(
    page.getByRole("dialog").getByRole("link", { name: "Security", exact: true }),
  ).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Open navigation" })).toBeFocused();
  await page.screenshot({ path: "/tmp/customer-sessions-mobile-dark.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.goto(base + "/account/security");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.screenshot({ path: "/tmp/customer-security-mobile-dark.png", fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
});

test("native agent consent requires an owned connection and customer can revoke approval", async ({
  browser,
  request,
}) => {
  const base = `/v1/admin/identity-directories/${directory}`;
  const settings = await call(request, base + "/settings");
  await call(
    request,
    base + "/settings",
    {
      expected_revision: settings.revision,
      signup_policy: settings.signup_policy,
      allow_organization_creation: settings.allow_organization_creation,
      allow_agent_delegation: true,
    },
    admin,
    "PUT",
  );
  const connector = await call(request, base + "/connectors", {
    name: "Calendar test",
    client_id: "fixture",
    client_secret: "connector-secret-canary",
    enabled: true,
  });
  const client = await call(request, base + "/clients", {
    name: "Calendar agent",
    enabled: true,
    token_endpoint_auth_method: "client_secret_basic",
    authorization_code: true,
    refresh_token: false,
    client_credentials: false,
    require_pkce: true,
    require_dpop: false,
    redirect_uris: [process.env.CUSTOMER_UI_TEST_RP + "/callback"],
    post_logout_redirect_uris: [],
    oidc_scopes: ["openid"],
    scope_ids: [],
  });
  await call(request, base + "/clients/" + client.id + "/secret", {
    expected_revision: client.revision,
  });
  const users = await call(request, base + "/users");
  const user = users.items.find(
    (u: { identifier: string }) => u.identifier === "solo@example.test",
  );
  await call(request, base + "/clients/" + client.id + "/users", { subject_id: user.id });
  await call(request, base + "/agents", {
    name: "Calendar assistant",
    client_id: client.id,
    providers: [
      { connector_id: connector.id, scopes: connector.scopes, authorization_duration_seconds: 600 },
    ],
    enabled: true,
  });
  const { createHash, randomUUID } = await import("node:crypto");
  const connection = randomUUID();
  const ctx = await browser.newContext({ javaScriptEnabled: false });
  const page = await ctx.newPage();
  const authorization = new URL(api + "/directories/" + directory + "/oauth/authorize");
  authorization.search = new URLSearchParams({
    client_id: client.id,
    redirect_uri: process.env.CUSTOMER_UI_TEST_RP + "/callback",
    response_type: "code",
    scope: "openid",
    state: "agent-fixture",
    nonce: "agent-nonce",
    code_challenge: createHash("sha256").update("V".repeat(43)).digest("base64url"),
    code_challenge_method: "S256",
    resource: api + "/directories/" + directory + "/provider-authorizations",
    provider_scope: connector.scopes.join(" "),
    connector_id: connector.id,
  }).toString();
  await page.goto(authorization.href);
  await page.getByLabel("Email address or username", { exact: true }).fill("SoLo@EXAMPLE.TEST");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Allow for 10 minutes", exact: true }),
  ).toBeDisabled();
  await expect(page.getByText(/Connect your service account to review/)).toBeVisible();
  await request.post(control + "/seed-agent-connection", {
    data: { directory, user: user.id, connector: connector.id, connection },
  });
  await request.post(control + "/set-agent-connection-status", {
    data: { directory, connection, status: "reconnect_required" },
  });
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Reconnect Calendar test", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Allow for 10 minutes", exact: true }),
  ).toBeDisabled();
  await request.post(control + "/set-agent-connection-status", {
    data: { directory, connection, status: "ready" },
  });
  await page.reload();
  await page.getByText("Manage service connection", { exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Reconnect Calendar test", exact: true }),
  ).toBeVisible();
  await expect(page.locator('input[name="reconnect_id"]')).toHaveValue(connection);
  await page.getByText("Manage service connection", { exact: true }).click();
  await page.getByLabel("Service account", { exact: true }).selectOption(connection + ":1");
  await expect(page.getByLabel("Access expires after", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Your connection stays saved.", { exact: true })).toBeVisible();
  await expect(page.getByText("10 minutes", { exact: true })).toBeVisible();
  await expect(page.locator('select[name="duration_seconds"]')).toHaveCount(0);
  for (const [mode, width, height] of [
    ["light", 1280, 720],
    ["light", 1024, 768],
    ["light", 657, 910],
    ["dark", 390, 844],
    ["dark", 640, 480],
  ] as const) {
    await ctx.addCookies([{ name: "auth360_appearance", value: `${mode}.emerald`, url: ui }]);
    await page.setViewportSize({ width, height });
    await page.reload();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await expect(page.locator('script[type="module"]')).toHaveCount(0);
    expect(
      await page.evaluate(() => document.documentElement.scrollHeight <= innerHeight + 1),
    ).toBe(true);
    for (const name of ["Allow for 10 minutes", "Cancel"]) {
      const box = await page.getByRole("button", { name, exact: true }).boundingBox();
      expect(box).not.toBeNull();
      expect(box!.y).toBeGreaterThanOrEqual(0);
      expect(box!.y + box!.height).toBeLessThanOrEqual(height);
    }
    await expect(
      page.getByText("The application may share permitted data with its model.", { exact: true }),
    ).toBeInViewport({ ratio: 1 });
    if (width >= 1024 && height >= 720) {
      await expect(page.getByLabel("Service account", { exact: true })).toBeInViewport({
        ratio: 1,
      });
      await expect(page.getByText(/After 10 minutes, Calendar assistant needs/)).toBeInViewport({
        ratio: 1,
      });
    }
    await page.screenshot({ path: `/tmp/agent-delegation-consent-${mode}.png`, fullPage: true });
    await page.screenshot({
      path: `/tmp/agent-delegation-consent-${width}-${height}-${mode}.png`,
      fullPage: true,
    });
  }
  await page.route(process.env.CUSTOMER_UI_TEST_RP + "/callback**", (r) =>
    r.fulfill({ contentType: "text/html", body: "<h1>Returned to agent</h1>" }),
  );
  // A forged native duration cannot override the developer's frozen policy.
  const consentCsrf = await page.locator('input[name="_csrf"]').first().inputValue();
  for (const duration of ["86401", "36000"]) {
    const forged = await ctx.request.post(page.url(), {
      headers: { Origin: ui },
      form: {
        _csrf: consentCsrf,
        approve: "true",
        connection: connection + ":1",
        duration_seconds: duration,
      },
      maxRedirects: 0,
    });
    expect(forged.status()).toBe(400);
  }
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Allow for 10 minutes", exact: true }),
  ).toBeEnabled();
  await page.getByRole("button", { name: "Allow for 10 minutes", exact: true }).focus();
  await expect(
    page.getByRole("button", { name: "Allow for 10 minutes", exact: true }),
  ).toBeFocused();
  await page.getByRole("button", { name: "Allow for 10 minutes", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Returned to agent" })).toBeVisible();
  await page.goto(ui + "/identity-directories/" + directory + "/account/agent-grants");
  await expect(page.getByRole("heading", { name: "Agent access", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Calendar agent View details" }).click();
  await expect(page.getByText("fixture-account", { exact: true })).toBeVisible();
  expect(await page.content()).not.toContain("connector-secret-canary");
  const detail = page.url();
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(ui + `/identity-directories/${directory}/account/access-history`);
  await expect(page.getByRole("heading", { name: "Access history", exact: true })).toBeVisible();
  await expect(
    page
      .getByRole("list", { name: "Delegation audit events" })
      .getByText("Access approved", { exact: true }),
  ).toBeVisible();
  // Rejected tampering attempts also carry the configured policy in audit history.
  await expect(
    page.getByText("Configured approval: 10 minutes", { exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main navigation" })).toBeVisible();
  await page.screenshot({ path: "/tmp/agent-delegation-history.png", fullPage: true });
  await page.goto(detail);
  const cookies = await ctx.cookies();
  await ctx.close();
  // Mutation dialogs hydrate only safe grant metadata, never protocol tokens.
  const hydrated = await browser.newContext();
  await hydrated.addCookies(cookies);
  const account = await hydrated.newPage();
  await account.goto(ui + `/identity-directories/${directory}/account/access-history`);
  await account.getByRole("combobox", { name: "Activity", exact: true }).click();
  await account.getByRole("option", { name: "Access approved", exact: true }).click();
  await expect.poll(() => new URL(account.url()).searchParams.get("outcome")).toBe("consented");
  await expect(account.getByRole("status").filter({ hasText: "1 active filter" })).toBeVisible();
  await expect(
    account.getByRole("link", { name: "Remove activity filter", exact: true }),
  ).toBeVisible();
  const applicationFilter = account.getByRole("combobox", { name: "Application", exact: true });
  await expect(applicationFilter).toHaveAttribute("data-slot", "select-trigger");
  await applicationFilter.focus();
  await account.keyboard.press("ArrowDown");
  await expect(account.getByRole("listbox")).toBeVisible();
  await account.keyboard.press("Escape");
  await expect(applicationFilter).toBeFocused();
  await expect(account.getByRole("button", { name: "Filter history", exact: true })).toHaveCount(0);
  await account.getByRole("link", { name: "Reset filters", exact: true }).click();
  await expect.poll(() => new URL(account.url()).search).toBe("");
  await expect(account.getByText("Showing all activity", { exact: true })).toBeVisible();
  await account.goto(detail);
  await account.getByRole("button", { name: "Revoke agent access", exact: true }).click();
  await account
    .getByRole("dialog")
    .getByRole("button", { name: "Revoke agent access", exact: true })
    .click();
  await expect(account.getByText("revoked", { exact: true })).toBeVisible();
  await expect(
    account.getByRole("button", { name: "Revoke agent access", exact: true }),
  ).toHaveCount(0);
  await expect(account.locator("main")).toContainText(/\d{4}-\d{2}-\d{2}T/);
  await account.setViewportSize({ width: 390, height: 844 });
  for (const mode of ["light", "dark"]) {
    for (const palette of ["emerald", "indigo", "amber", "slate"]) {
      await setAppearance(account, mode, palette);
      if (await account.getByRole("dialog").isVisible()) {
        await account.keyboard.press("Escape");
        await expect(account.getByRole("button", { name: "Open navigation" })).toBeFocused();
      }
      expect(
        await account.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);
    }
    await account.screenshot({ path: "/tmp/agent-access-mobile-" + mode + ".png", fullPage: true });
    await account.goto(ui + "/identity-directories/" + directory + "/account/connections");
    await expect(account.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
    await expect(
      account.getByRole("button", { name: "Reconnect account", exact: true }),
    ).toBeVisible();
    await expect(account.getByPlaceholder("Filter loaded results…")).toHaveCount(0);
    expect(
      await account.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    ).toBe(true);
    await account.screenshot({
      path: "/tmp/agent-connections-mobile-" + mode + ".png",
      fullPage: true,
    });
    await account.goto(detail);
  }
  await account.setViewportSize({ width: 1280, height: 900 });
  await account.goto(ui + "/identity-directories/" + directory + "/account/connections");
  await account.screenshot({ path: "/tmp/customer-connections-desktop.png", fullPage: true });
  // The second grant must be supported by actual connector policy, too.
  await call(
    request,
    base + "/connectors/" + connector.id,
    {
      expected_revision: connector.revision,
      name: connector.name,
      kind: connector.kind,
      configuration: connector.configuration,
      client_id: connector.client_id,
      enabled: true,
      scopes: [...connector.scopes, "https://www.googleapis.com/auth/calendar.readonly"],
    },
    admin,
    "PATCH",
  );
  const eventsConnection = randomUUID();
  await request.post(control + "/seed-calendar-events-permission", {
    data: { directory, user: user.id, connector: connector.id, connection: eventsConnection },
  });
  await account.reload();
  const service = account.locator(".connection-service").filter({
    has: account.getByRole("heading", { name: "Calendar test", exact: true }),
  });
  await expect(service.locator(".connection-account")).toHaveCount(1);
  await expect(service.getByText("Account connected", { exact: true })).toBeVisible();
  await expect(service.getByText("2 accounts connected", { exact: true })).toHaveCount(0);
  await expect(service.getByText("Permissions", { exact: true })).toBeVisible();
  await expect(service.getByRole("button", { name: "Reconnect account", exact: true })).toHaveCount(
    1,
  );
  await expect(service.locator('input[name="reconnect_account_id"]')).toHaveCount(1);
  await expect(service.getByText("provider-account@example.test", { exact: true })).toBeVisible();
  await service.getByText("Manage account", { exact: true }).click();
  await expect(
    service.getByRole("link", {
      name: "Calendar availability: permissions and disconnect",
      exact: true,
    }),
  ).toHaveAttribute("href", new RegExp(`/connections/${connection}$`));
  await expect(
    service.getByRole("link", { name: "Calendar events: permissions and disconnect", exact: true }),
  ).toHaveAttribute("href", new RegExp(`/connections/${eventsConnection}$`));
  for (const width of [1280, 390]) {
    await account.setViewportSize({ width, height: 900 });
    for (const mode of ["light", "dark"]) {
      await setAppearance(account, mode, "slate");
      expect(
        await account.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      ).toBe(true);
      await account.screenshot({
        path: `/tmp/customer-permission-groups-${width}-${mode}.png`,
        fullPage: true,
      });
    }
  }
  await account.goto(ui + "/identity-directories/" + directory + "/account/connections");
  let providerScopes: string[] = [];
  await account.route("https://accounts.google.com/**", (route) => {
    providerScopes = (new URL(route.request().url()).searchParams.get("scope") ?? "")
      .split(" ")
      .sort();
    return route.fulfill({ contentType: "text/html", body: "<h1>Provider reconnect</h1>" });
  });
  await service.getByRole("button", { name: "Reconnect account", exact: true }).click();
  await expect(
    account.getByRole("heading", { name: "Provider reconnect", exact: true }),
  ).toBeVisible();
  expect(providerScopes).toHaveLength(3);
  expect(providerScopes).toContain("openid");
  expect(providerScopes).toContain("https://www.googleapis.com/auth/calendar.freebusy");
  expect(providerScopes).toContain("https://www.googleapis.com/auth/calendar.readonly");
  await account.route(process.env.CUSTOMER_UI_TEST_RP + "/callback**", (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Delegation cancelled</h1>" }),
  );
  await account.goto(authorization.href);
  await expect(
    account.getByRole("heading", { name: "Delegate access to Calendar assistant" }),
  ).toBeVisible();
  await account.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(account.getByRole("heading", { name: "Delegation cancelled" })).toBeVisible();
  expect(new URL(account.url()).searchParams.get("error")).toBe("access_denied");
  expect(new URL(account.url()).searchParams.get("state")).toBe("agent-fixture");
  // Exercise real expiration with a short developer-configured approval, without
  // bypassing the database's immutable authorization deadline.
  const expiry = await call(request, base + "/agents/provision", {
    name: "Expiry test agent",
    redirect_uris: [process.env.CUSTOMER_UI_TEST_RP + "/callback"],
    providers: [
      { connector_id: connector.id, scopes: connector.scopes, authorization_duration_seconds: 1 },
    ],
  });
  await call(request, base + "/clients/" + expiry.agent.client_id + "/users", {
    subject_id: user.id,
  });
  const shortAuthorization = new URL(authorization.href);
  shortAuthorization.searchParams.set("client_id", expiry.agent.client_id);
  shortAuthorization.searchParams.set("state", "expiry-fixture");
  shortAuthorization.searchParams.set("nonce", "expiry-nonce");
  await account.route(process.env.CUSTOMER_UI_TEST_RP + "/callback**", (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Expiry test returned</h1>" }),
  );
  await account.goto(shortAuthorization.href);
  await account.getByRole("button", { name: "Allow for 1 second", exact: true }).click();
  await expect(account.getByRole("heading", { name: "Expiry test returned" })).toBeVisible();
  await account.goto(ui + "/identity-directories/" + directory + "/account/agent-grants");
  await account.getByRole("link", { name: "Expiry test agent View details" }).click();
  await expect
    .poll(async () => {
      await account.reload();
      return account.getByText("expired", { exact: true }).isVisible();
    })
    .toBe(true);
  await account.screenshot({ path: "/tmp/agent-expired-delegation.png", fullPage: true });
  await hydrated.close();
});

test("connector catalog offers Salesforce and custom OAuth setup as native pages", async ({
  browser,
}) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const path = ui + "/native/connector_create?identity_directory_id=" + directory;
  await page.goto(path);
  await expect(page.getByRole("navigation", { name: "Connector catalog" })).toBeVisible();
  await page.getByRole("link", { name: "Salesforce", exact: true }).click();
  await expect(page.getByLabel("Salesforce My Domain URL", { exact: true })).toBeVisible();
  await expect(page.getByText(/authorization-code flow with PKCE/)).toBeVisible();
  await expect(page.locator('input[name="client_secret"]')).toHaveAttribute("type", "password");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await page.goto(path);
  await page.getByRole("link", { name: "Custom OAuth 2.0 service", exact: true }).click();
  await expect(page.getByLabel("Additional scopes (manual)", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Read action URL", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Token endpoint authentication", { exact: true })).toHaveValue(
    "client_secret_post",
  );
  await page.goto(path);
  await page.getByRole("link", { name: "Gmail", exact: true }).click();
  const scopeInput = page.getByLabel("Additional scopes (manual)", { exact: true });
  await expect(scopeInput).toHaveJSProperty("tagName", "TEXTAREA");
  await expect(scopeInput).toHaveValue("");
  await expect(page.locator('input[name="scope_choice"][value="openid"]')).toBeChecked();
  await expect(
    page.locator(
      'input[name="scope_choice"][value="https://www.googleapis.com/auth/gmail.readonly"]',
    ),
  ).toBeChecked();
  await expect(
    page.locator(
      'input[name="scope_choice"][value="https://www.googleapis.com/auth/gmail.compose"]',
    ),
  ).toBeChecked();
  await scopeInput.fill("provider.custom.read");
  await page.getByLabel("Configuration name", { exact: true }).fill("Gmail Production");
  await page.locator('input[name="client_id"]').fill("gmail-native-client");
  await page.locator('input[name="client_secret"]').fill("gmail-client-secret-canary");
  await page.getByRole("button", { name: "Create connector", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Gmail", exact: true })).toBeVisible();
  await expect(page.getByText("Gmail Production", { exact: true })).toBeVisible();
  await expect(page.getByText(/Provider scopes:/)).toContainText(
    "https://www.googleapis.com/auth/gmail.compose",
  );
  expect(await page.content()).not.toContain("gmail-client-secret-canary");
  await expect(page.getByText(/Provider scopes:/)).toContainText("provider.custom.read");
  const configurationUrl = page.url();
  await page.locator('a[href*="connector_update"]').click();
  await expect(page.getByLabel("Configuration name", { exact: true })).toHaveValue(
    "Gmail Production",
  );
  await expect(page.getByLabel("Additional scopes (manual)", { exact: true })).toHaveValue(
    "provider.custom.read",
  );
  await page.getByLabel("Configuration name", { exact: true }).fill("Gmail Main Workspace");
  await page.locator('button[type="submit"]').click();
  await expect(page).toHaveURL(configurationUrl);
  await expect(page.getByText("Gmail Main Workspace", { exact: true })).toBeVisible();
  expect(await page.content()).not.toContain("gmail-client-secret-canary");
  await context.close();
});

test("guided agent creation provisions multiple services without manual scopes or hydrated secrets", async ({
  browser,
  request,
}) => {
  const first = await call(request, `/v1/admin/identity-directories/${directory}/connectors`, {
    name: "Setup Calendar",
    client_id: "setup-calendar",
    client_secret: "setup-calendar-secret",
    enabled: true,
  });
  const second = await call(request, `/v1/admin/identity-directories/${directory}/connectors`, {
    name: "Setup Calendar Two",
    client_id: "setup-calendar-two",
    client_secret: "setup-calendar-secret-two",
    enabled: true,
  });
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(ui + `/admin/identity-directories/${directory}/agents`);
  await page.getByRole("link", { name: "Create agent", exact: true }).first().click();
  await expect(page.getByRole("heading", { name: "Create agent", exact: true })).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(page.getByLabel("Application ID", { exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Action scope ID", { exact: true })).toHaveCount(0);
  await page.getByLabel("Agent name", { exact: true }).fill("Guided actor");
  await page
    .getByLabel("Backend callback URLs", { exact: true })
    .fill("https://agent.example.test/callback");
  await page.locator(`[id="service-${first.id}-0"]`).check();
  await page.locator(`[id="service-${second.id}-0"]`).check();
  await page.locator(`[id="service-${first.id}-1"]`).check();
  await page.locator(`[id="service-${second.id}-1"]`).check();
  const response = await Promise.all([
    page.waitForNavigation(),
    page.getByRole("button", { name: "Create agent", exact: true }).click(),
  ]);
  expect(response[0]?.headers()["cache-control"]).toContain("no-store");
  await expect(page.getByRole("heading", { name: "Agent created", exact: true })).toBeVisible();
  const secret = await page.locator("pre").innerText();
  expect(secret.length).toBeGreaterThan(31);
  await expect(page.locator('script[type="module"]')).toHaveCount(0);
  await page.getByRole("link", { name: "Continue to agent setup" }).click();
  expect(await page.content()).not.toContain(secret);
  await expect(
    page
      .locator("details")
      .filter({ has: page.getByText("Integration setup guide", { exact: true }) }),
  ).not.toHaveAttribute("open", "");
  await expect(
    page.getByRole("link", { name: "Manage connected services", exact: true }),
  ).toHaveCount(1);
  await expect(page.getByRole("link", { name: "View application", exact: true })).toBeVisible();
  const applicationHref = await page
    .getByRole("link", { name: "View application", exact: true })
    .getAttribute("href");
  await page.goto(ui + applicationHref);
  await expect(
    page.getByRole("region", { name: "Application and connected services" }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Guided actor", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Setup Calendar", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Setup Calendar", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Used by applications", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Guided actor", exact: true })).toBeVisible();
  await page.goto(ui + `/admin/identity-directories/${directory}/connectors`);
  await expect(page.getByRole("region", { name: "Connected app providers" })).toBeVisible();
  await expect(page.locator("#provider-configurations")).toHaveCount(0);
  await page.getByLabel("Search connected apps", { exact: true }).fill("gMa");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "View Gmail configurations", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "View Google Calendar configurations", exact: true }),
  ).toHaveCount(0);
  await expect(page.getByRole("status")).toContainText("Search active: gMa");
  await page.getByRole("link", { name: "Reset search", exact: true }).click();
  await page.screenshot({
    path: "/private/tmp/customer-provider-search-overview.png",
    fullPage: true,
  });
  await page
    .getByRole("link", { name: "View Google Calendar configurations", exact: true })
    .click();
  await expect(page).toHaveURL(new RegExp(`/connectors/apps/${String(first.connected_app_id)}$`));
  expect(first.connected_app_id).toBe(second.connected_app_id);
  await expect(page.getByRole("group", { name: "Choose provider" })).toHaveCount(0);
  await expect(
    page.getByRole("heading", { name: "Google Calendar configurations", exact: true, level: 1 }),
  ).toBeVisible();
  await expect(page.getByRole("link", { name: "Manage configuration", exact: true })).toHaveCount(
    0,
  );
  const configurationLinks = page.getByRole("link", { name: "View configuration", exact: true });
  const configurationTargets = await configurationLinks.evaluateAll((links) =>
    links.map((link) => link.getAttribute("href")),
  );
  expect(configurationTargets.length).toBeGreaterThanOrEqual(2);
  expect(new Set(configurationTargets).size).toBe(configurationTargets.length);
  await page.screenshot({
    path: "/private/tmp/customer-provider-configuration-list.png",
    fullPage: true,
  });
  await page.getByLabel("Search OAuth configurations", { exact: true }).fill("setup CALENDAR two");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.getByRole("link", { name: "View configuration", exact: true })).toHaveCount(1);
  await expect(
    page.getByRole("heading", { name: "Setup Calendar Two", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "Setup Calendar", exact: true })).toHaveCount(0);
  await expect(page).not.toHaveURL(/cursor=/);
  await page.getByRole("link", { name: "Reset search", exact: true }).click();
  await page.getByRole("link", { name: "All connected apps" }).click();
  await expect(page.locator("#provider-configurations")).toHaveCount(0);
  await page.goBack();
  await expect(
    page.getByRole("heading", { name: "Google Calendar configurations", level: 1 }),
  ).toBeVisible();
  await page.goto(ui + applicationHref);
  await page.getByRole("link", { name: "Manage connected services", exact: true }).first().click();
  await expect(page.getByText("Setup Calendar", { exact: true })).toBeVisible();
  await expect(page.getByText("Setup Calendar Two", { exact: true })).toBeVisible();
  const bindingsUrl = page.url();
  const bindingsPath = bindingsUrl.replace(ui, "/v1");
  const before = (await call(request, bindingsPath)).items.find(
    (binding: { connector_id: string }) => binding.connector_id === first.id,
  );
  expect(before.authorization_duration_seconds).toBe(600);
  const editorContext = await browser.newContext({ storageState: await context.storageState() });
  const editor = await editorContext.newPage();
  await editor.goto(bindingsUrl);
  const row = editor.getByRole("row").filter({ hasText: "Setup Calendar" }).filter({
    hasNotText: "Setup Calendar Two",
  });
  await expect(row.getByRole("cell", { name: "600", exact: true })).toBeVisible();
  await row.getByRole("button", { name: "Edit service approval", exact: true }).click();
  const edit = editor.getByRole("dialog");
  await edit.getByLabel("Approval duration (seconds)", { exact: true }).fill("900");
  await edit.getByRole("button", { name: "Edit service approval", exact: true }).click();
  await expect(edit).toBeHidden();
  const after = (await call(request, bindingsPath)).items.find(
    (binding: { connector_id: string }) => binding.connector_id === first.id,
  );
  expect(after.authorization_duration_seconds).toBe(900);
  expect(after.revision).toBe(before.revision + 1);
  expect(after.scopes).toEqual(before.scopes);
  await editor.goto(ui + `/admin/identity-directories/${directory}/access-history`);
  await expect(editor.getByRole("heading", { name: "Access history", exact: true })).toBeVisible();
  await expect(editor.getByRole("navigation", { name: "Main navigation" })).toBeVisible();
  await editor.getByRole("combobox", { name: "Activity", exact: true }).click();
  await editor.getByRole("option", { name: "Approval duration configured", exact: true }).click();
  await expect
    .poll(() => new URL(editor.url()).searchParams.get("outcome"))
    .toBe("duration_configured");
  await expect(editor.getByRole("list", { name: "Active filters" })).toContainText(
    "Approval duration configured",
  );
  await editorContext.close();
  await page.goto(ui + `/admin/identity-directories/${directory}/connectors/${first.id}`);
  await expect(page.getByText(/Provider scopes:/)).toBeVisible();
  await expect(page.getByRole("link", { name: "View linked resource and scopes" })).toHaveCount(0);
  await context.close();
});

test("shared account footer, real disclosure state and permanent connector deletion", async ({
  page,
  request,
}) => {
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  const base = `/v1/admin/identity-directories/${directory}`;
  const connector = await call(request, base + "/connectors", {
    name: "Delete rehearsal",
    client_id: "delete-client",
    client_secret: "delete-secret-canary",
    enabled: true,
  });
  await page.goto(`${ui}/admin/identity-directories/${directory}/connectors/${connector.id}`);
  await expect(
    page.locator(".sidebar-account-row").getByRole("link", { name: "Sign out" }),
  ).toBeVisible();
  const divider = page.getByRole("separator", { name: "Resize sidebar" });
  await expect(divider).toBeVisible();
  const sidebarPanel = page.locator(".console-sidebar-panel");
  await expect.poll(async () => Math.round((await sidebarPanel.boundingBox())!.width)).toBe(240);
  await divider.focus();
  await page.keyboard.press("ArrowRight");
  await expect.poll(async () => (await sidebarPanel.boundingBox())!.width).toBeGreaterThan(240);
  const handle = (await divider.boundingBox())!;
  await page.mouse.move(handle.x + handle.width / 2, handle.y + 200);
  await page.mouse.down();
  await page.mouse.move(handle.x + 800, handle.y + 200);
  await page.mouse.up();
  await expect.poll(async () => Math.round((await sidebarPanel.boundingBox())!.width)).toBe(360);
  const enlarged = (await divider.boundingBox())!;
  await page.mouse.move(enlarged.x, enlarged.y + 200);
  await page.mouse.down();
  await page.mouse.move(0, enlarged.y + 200);
  await page.mouse.up();
  await expect.poll(async () => Math.round((await sidebarPanel.boundingBox())!.width)).toBe(220);
  const selector = page.getByRole("combobox", { name: "Switch directory", includeHidden: true });
  const footer = await page.locator(".console-footer").boundingBox();
  const account = await page.locator(".console-sidebar > .sidebar-account").boundingBox();
  expect(Math.abs(footer!.y - account!.y)).toBeLessThanOrEqual(1);
  const theme = page.getByRole("button", { name: "Appearance and theme" });
  await theme.click();
  await expect(theme).toHaveAttribute("data-state", "open");
  await page.keyboard.press("Escape");
  await expect(theme).toHaveAttribute("data-state", "closed");
  await selector.click();
  await expect(selector).toHaveAttribute("data-state", "open");
  await expect(selector).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("Escape");
  await expect(selector).toHaveAttribute("data-state", "closed");
  await expect(selector).toHaveAttribute("aria-expanded", "false");
  await page.getByRole("button", { name: "Delete connected app", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("This cannot be undone");
  await expect(dialog).toContainText("Audit history is retained");
  await expect(dialog.getByLabel("Snapshot")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Delete connected app", exact: true }).click();
  await expect(page.getByText("Permanently deleted", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Delete connected app", exact: true })).toHaveCount(
    0,
  );
  await page.goto(`${ui}/admin/identity-directories/${directory}/connectors`);
  await expect(page.getByText("Delete rehearsal", { exact: true })).toHaveCount(0);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(divider).toBeHidden();
  await page.getByRole("button", { name: "Open navigation" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.getByRole("button", { name: "Close navigation" }).click();
});

test("native service connection freshness returns through sign-in without replaying Connect", async ({
  browser,
  request,
}) => {
  const ctx = await browser.newContext({ javaScriptEnabled: false });
  const page = await ctx.newPage();
  const connections = ui + "/identity-directories/" + directory + "/account/connections";
  await page.goto(ui + "/identity-directories/" + directory + "/login");
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.goto(connections);
  const users = await call(request, `/v1/admin/identity-directories/${directory}/users`);
  const user = users.items.find(
    (entry: { identifier: string }) => entry.identifier === "solo@example.test",
  );
  await request.post(control + "/age-connection-customer-session", {
    data: { directory, user: user.id },
  });
  await page.getByRole("button", { name: "Connect Calendar test", exact: true }).click();
  await expect(page.getByRole("heading", { name: /Sign in to/ })).toBeVisible();
  await expect(page.getByText(/Sign in again to connect your service/)).toBeVisible();
  await page.getByLabel("Email address or username", { exact: true }).fill("solo@example.test");
  await page.getByLabel("Password", { exact: true }).fill("replacement fixture password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(connections);
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toBeVisible();
  await page.route("https://accounts.google.com/**", (route) =>
    route.fulfill({ contentType: "text/html", body: "<h1>Provider authorization reached</h1>" }),
  );
  await page.getByRole("button", { name: "Connect Calendar test", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Provider authorization reached" })).toBeVisible();
  await ctx.close();
});

test("native registration links an existing application without replacing its credentials", async ({
  browser,
  request,
}) => {
  const base = `/v1/admin/identity-directories/${directory}`;
  const scopes = [
    "https://www.googleapis.com/auth/calendar.freebusy",
    "https://www.googleapis.com/auth/calendar.readonly",
    "openid",
  ];
  const connector = await call(request, base + "/connectors", {
    name: "Existing app Calendar",
    kind: "google_calendar",
    client_id: "existing-provider-client",
    client_secret: "fixture-provider-secret",
    enabled: true,
    scopes,
  });
  const client = await call(request, base + "/clients", {
    name: "Existing application",
    enabled: true,
    token_endpoint_auth_method: "client_secret_basic",
    authorization_code: true,
    refresh_token: false,
    client_credentials: false,
    require_pkce: true,
    require_dpop: false,
    redirect_uris: ["https://existing.example.test/callback"],
    post_logout_redirect_uris: [],
    oidc_scopes: ["openid"],
    scope_ids: [],
  });
  await call(request, base + `/clients/${client.id}/secret`, {
    expected_revision: client.revision,
  });
  const before = await call(request, base + `/clients/${client.id}`);
  const inventory = await call(request, base + "/clients");
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(ui + "/admin/login");
  await page.getByLabel("Identifier", { exact: true }).fill("owner@example.test");
  await page.getByLabel("Password", { exact: true }).fill("fixture owner password");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(ui + `/admin/identity-directories/${directory}/agents`);
  await page.getByRole("link", { name: "Register existing agent", exact: true }).click();
  await page.getByLabel("Agent name", { exact: true }).fill("Existing app agent");
  await page.getByLabel("Existing application ID", { exact: true }).fill(client.id);
  await expect(page.getByLabel("Backend callback URLs", { exact: true })).toHaveCount(0);
  await expect(page.locator('script[type="module"]')).toHaveCount(0);
  await page.locator(`[id="duration-${connector.id}"]`).fill("10");
  for (let index = 0; index < scopes.length; index++)
    await page.locator(`[id="service-${connector.id}-${index}"]`).check();
  await page.getByRole("button", { name: "Register existing agent", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Existing app agent", exact: true }),
  ).toBeVisible();
  await expect(page.getByText("Allowed · Approval: 10 minutes", { exact: false })).toBeVisible();
  expect(await call(request, base + `/clients/${client.id}`)).toEqual(before);
  expect(await call(request, base + "/clients")).toEqual(inventory);
  const agents = await call(request, base + "/agents");
  const agent = agents.items.find((entry: { client_id: string }) => entry.client_id === client.id);
  const bindings = await call(request, base + `/agents/${agent.id}/bindings`);
  expect(bindings.items).toEqual([
    expect.objectContaining({
      connector_id: connector.id,
      scopes,
      authorization_duration_seconds: 600,
      enabled: true,
    }),
  ]);
  await context.close();
});
