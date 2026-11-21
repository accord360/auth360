import { randomUUID, randomBytes, createHash } from "node:crypto";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { expect, test as base } from "./security-fixture";
import { verifyThemeMatrix } from "./visual-helpers";

const test = base.extend<{ callbackOrigin: string }>({
  callbackOrigin: async ({ baseURL }, use) => {
    if (!baseURL) throw new Error("A local web test URL is required.");
    const server = createServer((_request, response) => {
      response.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store" });
      response.end("<h1>Application Callback</h1>");
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Local callback did not start.");
    try {
      await use(`http://127.0.0.1:${address.port}`);
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  },
});

test("Client onboarding, exact callbacks, configuration and one-time credentials survive safe reloads", async ({
  page,
  context,
  callbackOrigin,
}) => {
  test.setTimeout(150_000);
  const log = process.env.AUTH360_E2E_API_LOG;
  test.skip(!log, "Set AUTH360_E2E_API_LOG to the isolated local API communication log.");
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const email = `clients-${randomUUID()}@example.test`;
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const standalone = process.env.WEB_TEST_MODE === "standalone";
  if (standalone) {
    await page.goto("/login");
    await page.getByLabel("Email", { exact: true }).fill(process.env.AUTH360_E2E_STANDALONE_EMAIL!);
    await page
      .getByLabel("Password", { exact: true })
      .fill(process.env.AUTH360_E2E_STANDALONE_PASSWORD!);
    await page.getByRole("button", { name: "Log In", exact: true }).click();
    await page.getByRole("link", { name: "Open Realm", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Standalone Web Realm", exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Active Tenant" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Tenants", exact: true })).toHaveCount(0);
    await page.goto("/tenants");
    await expect(
      page.getByRole("heading", { name: "Standalone Web Realm", exact: true }),
    ).toBeVisible();
  } else {
    await page.goto("/register");
    await page.getByLabel("Your Name", { exact: true }).fill("Client Journey User");
    await page.getByLabel("Email", { exact: true }).fill(email);
    await page.getByLabel("Tenant Name", { exact: true }).fill("Client Journey Tenant");
    await page.getByLabel("Password", { exact: true }).fill(`Synthetic-${randomUUID()}-Aa1!`);
    await page.getByRole("button", { name: "Create Account", exact: true }).click();
    await expect(page.getByRole("status")).toContainText("Check your email");
    let token: string | undefined;
    await expect
      .poll(async () => {
        token = (await readFile(log!, "utf8"))
          .split("\n")
          .reverse()
          .find((line) => line.includes(`recipient=${email} `))
          ?.match(/token=([A-Za-z0-9_.-]+)/)?.[1];
        return Boolean(token);
      })
      .toBe(true);
    await page.goto(`/signup?token=${encodeURIComponent(token!)}`);
    await page.getByRole("link", { name: "Client Journey Tenant", exact: true }).click();
    await page.getByRole("link", { name: "Create Realm", exact: true }).click();
    await page.getByLabel("Realm Name", { exact: true }).fill("Client Journey Realm");
    await page
      .getByLabel("Realm Slug", { exact: true })
      .fill(`clients-${randomUUID().slice(0, 8)}`);
    await page.getByRole("button", { name: "Create Realm", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Client Journey Realm", exact: true }),
    ).toBeVisible();
  }
  const realmUrl = page.url();
  if (standalone) {
    // The bootstrap Realm Administrator deliberately lacks security-administrator authority.
    await expect(page.getByRole("link", { name: "Keys and Credentials", exact: true })).toHaveCount(
      0,
    );
  } else {
    await page.goto(`${realmUrl}/settings`);
    await page.getByRole("link", { name: "Keys and Credentials", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Keys and Credentials", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByText("Encrypted credential storage is unavailable.", { exact: false }),
    ).toHaveCount(0);
    await page.getByRole("button", { name: "Rotate Signing Key", exact: true }).focus();
    await expect(
      page.getByRole("button", { name: "Rotate Signing Key", exact: true }),
    ).toBeFocused();
    await page.getByRole("button", { name: "Rotate Signing Key", exact: true }).press("Enter");
    await expect(page.getByRole("cell", { name: "active", exact: true })).toBeVisible();
    const custodyResponse = await page.request.get(page.url());
    expect(custodyResponse.headers()["cache-control"]).toBe("no-store");
    expect(await custodyResponse.text()).toContain("Keys and Credentials");
    await page.goto(realmUrl);
  }

  await page.goto(`${realmUrl.replace(/\/$/, "")}/settings`);
  await page.getByLabel("Access Token Lifetime (Seconds)", { exact: true }).fill("20");
  await expect(page.getByLabel("Access Token Lifetime (Seconds)", { exact: true })).toHaveAttribute(
    "aria-invalid",
    "true",
  );
  await page.getByLabel("Access Token Lifetime (Seconds)", { exact: true }).fill("600");
  await page
    .getByRole("checkbox", { name: "Refresh Token Rotation (Required)", exact: true })
    .uncheck();
  await expect(
    page.getByRole("checkbox", { name: "Refresh Token Rotation (Required)", exact: true }),
  ).toHaveAttribute("aria-invalid", "true");
  await expect(
    page.getByRole("button", { name: "Save Realm Security", exact: true }),
  ).toBeDisabled();
  await page
    .getByRole("checkbox", { name: "Refresh Token Rotation (Required)", exact: true })
    .check();
  await page.getByRole("checkbox", { name: "Enable OIDC", exact: true }).check();
  await page.getByRole("button", { name: "Save Realm Security", exact: true }).click();
  await expect(
    page.getByText("OIDC cannot be enabled before the provider capability is implemented", {
      exact: true,
    }),
  ).toBeVisible();
  await page.getByRole("checkbox", { name: "Enable OIDC", exact: true }).uncheck();
  await page.getByRole("button", { name: "Save Realm Security", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Save Realm Security", exact: true }),
  ).toBeEnabled();
  await page.reload();
  await expect(page.getByLabel("Access Token Lifetime (Seconds)", { exact: true })).toHaveValue(
    "600",
  );
  await expect(page.getByRole("checkbox", { name: "Enable OIDC", exact: true })).not.toBeChecked();
  await page.goto(realmUrl);
  if (await page.getByRole("button", { name: "Activate Signing Key", exact: true }).count())
    await page.getByRole("button", { name: "Activate Signing Key", exact: true }).click();
  await expect(page.getByRole("button", { name: "Activate Signing Key", exact: true })).toHaveCount(
    0,
  );
  await page.goto(`${realmUrl}/settings`);
  await page.getByRole("button", { name: "Copy Issuer", exact: true }).click();
  const issuer = await page.evaluate(() => navigator.clipboard.readText());
  await page.getByRole("link", { name: "Resource Servers", exact: true }).click();
  await expect(page.getByRole("table")).toBeVisible();
  await expect(page.getByLabel("Resource Name", { exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "Create Resource Server", exact: true }).click();
  await expect(page.getByLabel("Resource Name", { exact: true })).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("navigation", { name: "breadcrumb" }).locator('[aria-current="page"]'),
  ).toHaveText("Create");
  await page.getByLabel("Resource Name", { exact: true }).fill("Browser Hello API");
  await page.getByRole("link", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toBeVisible();
  await page.getByRole("button", { name: "Keep Editing", exact: true }).click();
  await expect(page.getByLabel("Resource Name", { exact: true })).toHaveValue("Browser Hello API");
  const audience = `https://api-${randomUUID()}.example.test`;
  await page.getByLabel("Resource Slug", { exact: true }).fill("browser-api");
  await page.getByLabel("Audience", { exact: true }).fill(audience);
  await page.getByRole("button", { name: "Create Resource Server", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Browser Hello API", exact: true, level: 1 }),
  ).toBeVisible();
  const groupName = `Browser Group ${randomUUID().slice(0, 8)}`;
  const updatedGroupName = `Updated ${groupName}`;
  const roleCode = `orders_reader_${randomUUID().slice(0, 8)}`;
  const roleName = `Order Reader ${randomUUID().slice(0, 8)}`;
  const localScope = `read_${randomUUID().slice(0, 8)}`;
  const testScope = `browser-api:${localScope}`;
  const resourceUrl = page.url();
  const directoryHtml = await (await context.request.get(`${realmUrl}/resources`)).text();
  expect(directoryHtml).toContain("<table");
  expect(directoryHtml).toContain("Browser Hello API");
  await page.getByRole("link", { name: "Back to Resource Servers", exact: true }).click();
  await page.getByLabel("Search by Name", { exact: true }).fill("no-matching-resource");
  await page.getByRole("button", { name: "Apply Filters", exact: true }).click();
  await expect(page.getByRole("cell", { name: /No matching resources/ })).toBeVisible();
  expect(new URL(page.url()).searchParams.get("q")).toBe("no-matching-resource");
  await page.reload();
  await expect(page.getByLabel("Search by Name", { exact: true })).toHaveValue(
    "no-matching-resource",
  );
  await page.getByRole("link", { name: "Clear Filters", exact: true }).click();
  await page.getByRole("link", { name: "Browser Hello API", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Browser Hello API", level: 1, exact: true }),
  ).toBeVisible();
  await verifyThemeMatrix(page);
  await page.getByRole("link", { name: "Create Scope", exact: true }).click();
  await expect(page.getByLabel("Scope Name", { exact: true })).toBeVisible();
  await page.reload();
  await page.getByLabel("Scope Name", { exact: true }).fill(localScope);
  await page.getByLabel("Description", { exact: true }).fill("Read hello");
  await page.getByRole("button", { name: "Create Scope", exact: true }).click();
  await expect(page.getByRole("heading", { name: localScope, exact: true })).toBeVisible();
  const scopeUrl = page.url();
  await page.reload();
  await expect(page.getByRole("heading", { name: localScope, exact: true })).toBeVisible();
  await page.goto(scopeUrl.slice(0, scopeUrl.lastIndexOf("/")));
  await expect(page.getByRole("heading", { name: "Scopes", exact: true })).toBeVisible();
  await page.getByLabel("Search by Name", { exact: true }).fill("missing-scope");
  await page.getByRole("button", { name: "Apply Filters", exact: true }).click();
  await expect(page.getByRole("cell", { name: /No matching resources/ })).toBeVisible();
  await page.reload();
  await expect(page.getByLabel("Search by Name", { exact: true })).toHaveValue("missing-scope");
  await page.getByRole("link", { name: "Clear Filters", exact: true }).click();
  await expect(page.getByRole("link", { name: localScope, exact: true })).toBeVisible();
  await page.goto(`${realmUrl}/users`);
  const realmUserName = `Browser Realm User ${randomUUID().slice(0, 8)}`;
  const realmEmail = `realm-${randomUUID()}@example.test`;
  const realmPassword = `Realm-${randomUUID()}-Aa1!`;
  await page.getByRole("link", { name: "Create Realm User", exact: true }).click();
  await expect(page.getByLabel("Display Name", { exact: true })).toBeVisible();
  await page.reload();
  await page.getByLabel("Display Name", { exact: true }).fill(realmUserName);
  await page.getByLabel("Email", { exact: true }).fill(realmEmail);
  await page.getByRole("button", { name: "Create Realm User", exact: true }).click();
  await expect(page.getByRole("heading", { name: realmUserName, exact: true })).toBeVisible();
  const userUrl = page.url();
  // An unclaimed User gets activation guidance rather than a blank member selector.
  await page.goto(`${realmUrl}/groups/new`);
  await page
    .getByLabel("Group Name", { exact: true })
    .fill(`Activation Group ${randomUUID().slice(0, 8)}`);
  await page
    .getByLabel("Group Slug", { exact: true })
    .fill(`activation-${randomUUID().slice(0, 8)}`);
  await page.getByLabel("Description", { exact: true }).fill("Activation eligibility regression");
  await page.getByRole("button", { name: "Create Group", exact: true }).click();
  await expect(page.getByRole("heading", { name: /^Activation Group/, level: 1 })).toBeVisible();
  const activationGroupUrl = page.url();
  await page.getByRole("button", { name: "Add Member", exact: true }).click();
  const memberDialog = page.getByRole("dialog");
  await expect(
    memberDialog.getByRole("region", { name: "Users awaiting activation" }),
  ).toContainText("set their password");
  await expect(
    memberDialog.getByRole("link", { name: `Review ${realmUserName}`, exact: true }),
  ).toHaveAttribute("href", new URL(userUrl).pathname);
  await memberDialog.getByRole("link", { name: `Review ${realmUserName}`, exact: true }).click();
  await expect(page.getByRole("heading", { name: realmUserName, exact: true })).toBeVisible();
  let recovery: string | undefined;
  await expect
    .poll(async () => {
      recovery = (await readFile(log!, "utf8"))
        .split("\n")
        .reverse()
        .find((line) => line.includes(`recipient=${realmEmail} `))
        ?.match(/token=([A-Za-z0-9_.-]+)/)?.[1];
      return Boolean(recovery);
    })
    .toBe(true);
  const recoveryUrl = `/recover?token=${encodeURIComponent(recovery!)}`;
  const recoveryHtml = await (await context.request.get(recoveryUrl)).text();
  expect(recoveryHtml).not.toContain("$tsr");
  expect(recoveryHtml).not.toContain('type="module"');
  await page.goto(recoveryUrl);
  await page.getByLabel("New Password", { exact: true }).fill(realmPassword);
  await page.getByRole("button", { name: "Set Password", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Your Password Has Been Set", exact: true }),
  ).toBeVisible();
  expect(await page.content()).not.toContain(realmPassword);
  expect(await page.content()).not.toContain(recovery!);
  const replay = await context.request.post("/recover", {
    headers: { Origin: new URL(page.url()).origin, "Sec-Fetch-Site": "same-origin" },
    form: { token: recovery!, password: realmPassword },
  });
  expect(await replay.text()).toContain("This Recovery Link Is No Longer Usable");
  await page.goto(userUrl);
  await expect(page.getByText("Status: active", { exact: true })).toBeVisible();
  await page.goto(activationGroupUrl);
  await page.getByRole("button", { name: "Add Member", exact: true }).click();
  await page.getByRole("combobox", { name: "Realm User", exact: true }).click();
  await page.getByRole("option", { name: realmUserName, exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Add Member", exact: true }).click();
  await expect(
    page.getByRole("button", { name: `Remove ${realmUserName}`, exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: `Remove ${realmUserName}`, exact: true }).click();
  await expect(page.getByText("No members yet.", { exact: true })).toBeVisible();
  await page.goto(`${realmUrl}/roles`);
  await expect(page.getByRole("table")).toBeVisible();
  await page.getByRole("link", { name: "Create Application Role", exact: true }).click();
  await page.reload();
  await page.getByLabel("Role Code", { exact: true }).fill(roleCode);
  await page.getByLabel("Role Name", { exact: true }).fill(roleName);
  await page.getByRole("checkbox", { name: testScope, exact: true }).check();
  await page.getByRole("button", { name: "Create Role", exact: true }).click();
  await expect(page.getByRole("heading", { name: roleName, exact: true, level: 1 })).toBeVisible();
  const roleUrl = page.url();
  await page.getByRole("button", { name: "User Role Actions", exact: true }).click();
  await page.getByLabel("Realm User ID", { exact: true }).fill(userUrl.split("/").at(-1)!);
  await page.getByRole("button", { name: "Apply User Role Action", exact: true }).click();
  await expect(page.getByText("Role granted.", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto(userUrl);
  await page.goto(realmUrl);
  await page.getByRole("link", { name: "OAuth Clients", exact: true }).click();
  const breadcrumb = page.getByRole("navigation", { name: "breadcrumb" });
  await expect(breadcrumb.locator('[aria-current="page"]')).toHaveText("OAuth Clients");
  await expect(breadcrumb.locator(`a[href="${new URL(realmUrl).pathname}"]`)).toBeVisible();
  await expect(breadcrumb.getByRole("link", { name: "Tenants", exact: true })).toHaveCount(
    standalone ? 0 : 1,
  );
  await expect(page.getByRole("link", { name: "Back to Realm", exact: true })).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath("oauth-clients.png"), fullPage: true });
  await expect(page.getByRole("table")).toBeVisible();
  await expect(page.getByLabel("Client Name", { exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "Create Client", exact: true }).click();
  await expect(page.getByLabel("Client Name", { exact: true })).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("navigation", { name: "breadcrumb" }).locator('[aria-current="page"]'),
  ).toHaveText("Create");
  await page.getByLabel("Client Name", { exact: true }).fill("Browser SPA");
  await page.getByLabel("Callback URI", { exact: true }).fill(`${callbackOrigin}/callback`);
  await page.getByRole("button", { name: "Create Client", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Browser SPA", exact: true, level: 1 }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Grant Scope", exact: true }).click();
  await page.getByRole("combobox", { name: "Available Scope", exact: true }).click();
  await page.getByRole("option", { name: new RegExp(`^${testScope} · `) }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Grant Scope", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Copy Integration Example", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Copy Integration Example", exact: true }).click();
  const interactiveExample = await page.evaluate(() => navigator.clipboard.readText());
  expect(interactiveExample).toContain("code_challenge_method");
  expect(interactiveExample).toContain("S256");
  await expect(page.getByRole("button", { name: "Revoke Scope", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Grant Client Access", exact: true }).click();
  await page.getByRole("combobox", { name: "Active Realm User", exact: true }).click();
  await page.getByRole("option", { name: realmUserName, exact: true }).click();
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Grant Client Access", exact: true })
    .click();
  await expect(page.getByText(`${realmUserName} · Direct access`, { exact: true })).toBeVisible();
  await page.reload();
  await expect(
    page
      .getByRole("heading", { name: "Callback URIs", exact: true })
      .locator("..")
      .getByText(`${callbackOrigin}/callback`, { exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Copy Client ID", exact: true }).click();
  const spaId = await page.evaluate(() => navigator.clipboard.readText());
  expect(spaId).toMatch(/^cli_/);
  await page.getByRole("button", { name: "Add Callback", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Add Callback URI", exact: true })).toBeVisible();
  await page.getByLabel("New Callback URI", { exact: true }).fill("https://spa.example/second");
  await page.getByRole("button", { name: "Add Callback URI", exact: true }).click();
  await expect(page.getByText("Callback URI added.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add Callback", exact: true })).toBeFocused();
  await expect(page.getByText("https://spa.example/second", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Remove Callback", exact: true }).last().click();
  await expect(page.getByText("https://spa.example/second", { exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "Edit Client", exact: true }).click();
  await expect(page.getByLabel("Client Name", { exact: true })).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("navigation", { name: "breadcrumb" }).locator('[aria-current="page"]'),
  ).toHaveText("Edit");
  const concurrentEditor = await context.newPage();
  await concurrentEditor.goto(page.url());
  await concurrentEditor.getByLabel("Client Name", { exact: true }).fill("Concurrent Browser SPA");
  await concurrentEditor.getByRole("button", { name: "Save Client", exact: true }).click();
  await expect(
    concurrentEditor.getByRole("heading", { name: "Concurrent Browser SPA", exact: true }),
  ).toBeVisible();
  await concurrentEditor.close();
  await page.getByLabel("Client Name", { exact: true }).fill("Updated Browser SPA");
  await page.getByRole("button", { name: "Save Client", exact: true }).click();
  await expect(
    page.getByRole("button", { name: "Reload Current Values", exact: true }),
  ).toBeVisible();
  await expect(page.getByLabel("Client Name", { exact: true })).toHaveValue("Updated Browser SPA");
  await page.getByRole("button", { name: "Reload Current Values", exact: true }).click();
  await page.getByRole("button", { name: "Keep Editing", exact: true }).click();
  await expect(page.getByLabel("Client Name", { exact: true })).toHaveValue("Updated Browser SPA");
  await page.getByRole("button", { name: "Reload Current Values", exact: true }).click();
  await page.getByRole("button", { name: "Discard and Reload", exact: true }).click();
  await expect(page.getByLabel("Client Name", { exact: true })).toHaveValue(
    "Concurrent Browser SPA",
  );
  await page.getByLabel("Client Name", { exact: true }).fill("Updated Browser SPA");
  await page.getByRole("button", { name: "Save Client", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Updated Browser SPA", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Edit Client", exact: true }).click();
  await page.getByLabel("Client Name", { exact: true }).fill("Browser SPA Final");
  await page.getByRole("button", { name: "Save Client", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Browser SPA Final", exact: true })).toBeVisible();
  const verifier = randomBytes(48).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorization = new URL(`${issuer}/oauth/authorize`);
  const state = randomUUID();
  authorization.search = new URLSearchParams({
    response_type: "code",
    client_id: spaId,
    redirect_uri: `${callbackOrigin}/callback`,
    scope: testScope,
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  await page.goto(authorization.toString());
  await expect(
    page.getByRole("heading", { name: "Sign In to Continue", exact: true }),
  ).toBeVisible();
  const hostedHtml = await (await context.request.get(page.url())).text();
  expect(hostedHtml).not.toContain("$tsr");
  expect(hostedHtml).not.toContain('type="module"');
  await page.getByLabel("Email", { exact: true }).fill(realmEmail);
  await page.getByLabel("Password", { exact: true }).fill("definitely-wrong");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("Email or password is incorrect");
  await page.getByLabel("Email", { exact: true }).fill(realmEmail);
  await page.getByLabel("Password", { exact: true }).fill(realmPassword);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Review Access", exact: true })).toBeVisible();
  await expect(page.getByText(testScope, { exact: true })).toBeVisible();
  const completion = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/auth/interaction/consent" &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Allow", exact: true }).click();
  const completed = await completion;
  expect(completed.status()).toBe(303);
  const callback = new URL(completed.headers()["location"]);
  expect(callback.origin + callback.pathname).toBe(`${callbackOrigin}/callback`);
  await expect(
    page.getByRole("heading", { name: "Application Callback", exact: true }),
  ).toBeVisible();
  expect(callback.searchParams.get("state")).toBe(state);
  const exchange = await context.request.post(`${issuer}/oauth/token`, {
    form: {
      grant_type: "authorization_code",
      client_id: spaId,
      code: callback.searchParams.get("code")!,
      redirect_uri: `${callbackOrigin}/callback`,
      code_verifier: verifier,
    },
  });
  expect(exchange.status()).toBe(200);
  const tokens = (await exchange.json()) as { access_token: string };
  const claims = JSON.parse(
    Buffer.from(tokens.access_token.split(".")[1], "base64url").toString(),
  ) as { sub: string; scope: string; iss: string; aud: string | string[] };
  expect(claims.sub).toBe(userUrl.split("/").at(-1));
  expect(claims.iss).toBe(issuer);
  expect(claims.scope).toBe(testScope);
  expect([claims.aud].flat()).toContain(audience);
  await page.goto(authorization.toString());
  await page.getByLabel("Email", { exact: true }).fill(realmEmail);
  await page.getByLabel("Password", { exact: true }).fill(realmPassword);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Review Access", exact: true })).toBeVisible();
  const consumedInteractionUrl = page.url();
  const denial = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === "/auth/interaction/consent" &&
      response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Deny", exact: true }).click();
  const denied = await denial;
  expect(denied.status()).toBe(303);
  const deniedCallback = new URL(denied.headers()["location"]);
  expect(deniedCallback.searchParams.get("error")).toBe("access_denied");
  expect(deniedCallback.searchParams.get("code")).toBeNull();
  await page.goto(consumedInteractionUrl);
  await expect(
    page.getByRole("heading", { name: "This Sign-In Request Is Unavailable", exact: true }),
  ).toBeVisible();
  await page.goto(roleUrl);
  await page.getByRole("button", { name: "User Role Actions", exact: true }).click();
  await page.getByLabel("Realm User ID", { exact: true }).fill(userUrl.split("/").at(-1)!);
  await page.getByRole("combobox", { name: "User Role Action", exact: true }).click();
  await page.getByRole("option", { name: "Revoke", exact: true }).click();
  await page.getByRole("button", { name: "Apply User Role Action", exact: true }).click();
  await expect(page.getByText("Role revoked.", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto(`${realmUrl}/clients`);
  await page.getByRole("link", { name: "Create Client", exact: true }).click();
  await page.getByLabel("Client Name", { exact: true }).fill("Browser Machine");
  await page.getByRole("combobox", { name: "Application Type", exact: true }).click();
  await page.getByRole("option", { name: "Machine-to-Machine", exact: true }).click();
  await expect(page.getByLabel("Callback URI", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Create Client", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Browser Machine", exact: true, level: 1 }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Grant Scope", exact: true }).click();
  await page.getByRole("combobox", { name: "Available Scope", exact: true }).click();
  await page.getByRole("option", { name: new RegExp(testScope) }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Grant Scope", exact: true }).click();
  await page.getByRole("button", { name: "Create Credential", exact: true }).click();
  await page.getByRole("button", { name: "Confirm Create Credential", exact: true }).click();
  await expect(page.getByText("Copy this secret now. It will not be shown again.")).toBeVisible();
  await page.getByRole("button", { name: "Copy New Client Secret", exact: true }).click();
  const oneTimeSecret = await page.evaluate(() => navigator.clipboard.readText());
  expect(oneTimeSecret.length).toBeGreaterThan(24);
  await page.getByRole("button", { name: "Copy Integration Example", exact: true }).click();
  const machineExample = await page.evaluate(() => navigator.clipboard.readText());
  expect(machineExample).toContain("client_credentials");
  expect(machineExample).not.toContain(oneTimeSecret);
  const html = await (await context.request.get(page.url())).text();
  expect(html).not.toContain(oneTimeSecret);
  expect(
    await page.evaluate(() =>
      JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage)]),
    ),
  ).not.toContain(oneTimeSecret);
  await page.reload();
  await expect(
    page.getByRole("button", { name: "Copy New Client Secret", exact: true }),
  ).toHaveCount(0);
  expect(await page.content()).not.toContain(oneTimeSecret);
  await page.getByRole("button", { name: "Revoke Credential", exact: true }).click();
  await expect(page.getByText("Credential revoked.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke Credential", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Revoke Scope", exact: true }).click();
  await expect(page.getByRole("button", { name: "Revoke Scope", exact: true })).toHaveCount(0);
  {
    await page.goto(`${realmUrl}/groups`);
    await page.getByRole("link", { name: "Create Realm Group", exact: true }).click();
    await expect(page.getByLabel("Group Name", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByLabel("Group Name", { exact: true }).fill(groupName);
    await page
      .getByLabel("Group Slug", { exact: true })
      .fill(`browser-${randomUUID().slice(0, 8)}`);
    await page.getByLabel("Description", { exact: true }).fill("Realm-local membership");
    await page.getByRole("button", { name: "Create Group", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: groupName, exact: true, level: 1 }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Add Member", exact: true }).click();
    await page.getByRole("combobox", { name: "Realm User", exact: true }).click();
    await page.getByRole("option", { name: realmUserName, exact: true }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Add Member", exact: true }).click();
    await expect(
      page.getByRole("button", { name: `Remove ${realmUserName}`, exact: true }),
    ).toBeVisible();
    const groupUrl = page.url();
    const anonymous = await context.browser()!.newContext();
    try {
      for (const detail of [
        userUrl,
        groupUrl,
        roleUrl,
        resourceUrl,
        `${realmUrl}/clients/${spaId}`,
      ]) {
        const response = await anonymous.request.get(detail, { maxRedirects: 0 });
        expect(response.status()).toBe(307);
        expect(response.headers().location).toContain("/auth/start?");
        expect(await response.text()).not.toContain("Confirm deletion");
      }
    } finally {
      await anonymous.close();
    }
    await page.goto(`${realmUrl}/clients/${spaId}`);
    await page.getByRole("button", { name: "Grant Group Access", exact: true }).click();
    await page.getByRole("combobox", { name: "Active Realm Group", exact: true }).click();
    await page.getByRole("option", { name: groupName, exact: true }).click();
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Grant Group Access", exact: true })
      .click();
    await expect(page.getByText(`Group: ${groupName} · 1 Members`, { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Revoke Direct Access", exact: true }).click();
    await expect(
      page.getByText("No direct Realm User access granted.", { exact: true }),
    ).toBeVisible();
    const resolution = async () => {
      const session = (await context.cookies(realmUrl)).find(
        (cookie) => cookie.name === "auth360_management_session",
      );
      if (!session) throw new Error("Management fixture session is unavailable.");
      const response = await context.request.get(
        `${process.env.API_URL}${new URL(realmUrl).pathname}/clients/${spaId}/access/resolution`,
        {
          headers: { Cookie: `${session.name}=${session.value}` },
          params: { realm_user_id: userUrl.split("/").at(-1)! },
        },
      );
      expect(response.status()).toBe(200);
      return response.json() as Promise<{
        direct: boolean;
        via_groups: string[];
        has_access: boolean;
      }>;
    };
    expect(await resolution()).toMatchObject({
      direct: false,
      has_access: true,
      via_groups: [groupUrl.split("/").at(-1)],
    });
    await page.goto(groupUrl);
    await page.getByRole("button", { name: "Delete Group", exact: true }).click();
    await page.getByRole("button", { name: "Confirm deletion", exact: true }).click();
    await expect(page.getByRole("alertdialog").getByRole("alert")).toBeVisible();
    await expect(
      page.getByRole("navigation", { name: "Resolve deletion dependencies" }),
    ).toBeVisible();
    expect(page.url()).toBe(groupUrl);
    await page.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.getByRole("link", { name: "Edit Realm Group", exact: true }).click();
    await expect(page.getByLabel("Group Name", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByRole("combobox", { name: "Group Status", exact: true }).click();
    await page.getByRole("option", { name: "Disabled", exact: true }).click();
    await page.getByRole("button", { name: "Save Group", exact: true }).click();
    await expect(page.getByText("Status: disabled", { exact: true })).toBeVisible();
    await expect.poll(async () => (await resolution()).has_access).toBe(false);
    await page.getByRole("link", { name: "Edit Realm Group", exact: true }).click();
    await page.getByRole("combobox", { name: "Group Status", exact: true }).click();
    await page.getByRole("option", { name: "Active", exact: true }).click();
    await page.getByLabel("Group Name", { exact: true }).fill(updatedGroupName);
    await page.getByRole("button", { name: "Save Group", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: updatedGroupName, exact: true, level: 1 }),
    ).toBeVisible();
    await expect.poll(async () => (await resolution()).has_access).toBe(true);
    await page.reload();
    await expect(
      page.getByRole("button", { name: `Remove ${realmUserName}`, exact: true }),
    ).toBeVisible();
    await page.goto(roleUrl);
    await expect(
      page.getByRole("heading", { name: roleName, exact: true, level: 1 }),
    ).toBeVisible();
    await page.reload();
    await page.getByRole("link", { name: "Edit Role", exact: true }).click();
    await expect(page.getByLabel("Role Description", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByLabel("Role Description", { exact: true }).fill("Read-only application role");
    await page.getByRole("button", { name: "Save Role", exact: true }).click();
    await expect(page.getByText("Read-only application role", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "User Role Actions", exact: true }).click();
    await page.getByLabel("Realm User ID", { exact: true }).fill(userUrl.split("/").at(-1)!);
    await page.getByRole("button", { name: "Apply User Role Action", exact: true }).click();
    await expect(page.getByText("Role granted.", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Group Role Actions", exact: true }).click();
    await page.getByLabel("Realm Group ID", { exact: true }).fill(groupUrl.split("/").at(-1)!);
    await page.getByRole("button", { name: "Apply Group Role Action", exact: true }).click();
    await expect(page.getByText("Role granted.", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await page
      .getByLabel("Preview Realm User ID", { exact: true })
      .fill(userUrl.split("/").at(-1)!);
    await page.getByRole("button", { name: "Preview Authority", exact: true }).click();
    await expect(page.getByText(`Direct roles: ${roleCode}`, { exact: true })).toBeVisible();
    await expect(page.getByText(`Group-derived roles: ${roleCode}`, { exact: true })).toBeVisible();
    await expect(page.getByText(`Effective scopes: ${testScope}`, { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "User Role Actions", exact: true }).click();
    await page.getByLabel("Realm User ID", { exact: true }).fill(userUrl.split("/").at(-1)!);
    await page.getByRole("combobox", { name: "User Role Action", exact: true }).click();
    await page.getByRole("option", { name: "Revoke", exact: true }).click();
    await page.getByRole("button", { name: "Apply User Role Action", exact: true }).click();
    await expect(page.getByText("Role revoked.", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByText(`Effective scopes: ${testScope}`, { exact: true })).toHaveCount(0);
    await page
      .getByLabel("Preview Realm User ID", { exact: true })
      .fill(userUrl.split("/").at(-1)!);
    await page.getByRole("button", { name: "Preview Authority", exact: true }).click();
    await expect(page.getByText("Direct roles: None", { exact: true })).toBeVisible();
    await expect(page.getByText(`Group-derived roles: ${roleCode}`, { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Group Role Actions", exact: true }).click();
    await page.getByLabel("Realm Group ID", { exact: true }).fill(groupUrl.split("/").at(-1)!);
    await page.getByRole("combobox", { name: "Group Role Action", exact: true }).click();
    await page.getByRole("option", { name: "Revoke", exact: true }).click();
    await page.getByRole("button", { name: "Apply Group Role Action", exact: true }).click();
    await expect(page.getByText("Role revoked.", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Delete Role", exact: true }).click();
    await page.getByRole("button", { name: "Confirm deletion", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Realm Roles", exact: true, level: 1 }),
    ).toBeVisible();
    await page.goto(groupUrl);
    await page.getByRole("button", { name: `Remove ${realmUserName}`, exact: true }).click();
    await expect(page.getByText("No members yet.", { exact: true })).toBeVisible();
    await expect.poll(async () => (await resolution()).has_access).toBe(false);
    await page.goto(`${realmUrl}/clients/${spaId}`);
    await page
      .getByRole("button", { name: `Revoke ${updatedGroupName} Access`, exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: `Revoke ${updatedGroupName} Access`, exact: true }),
    ).toHaveCount(0);
    await page.goto(groupUrl);
    await page.getByRole("button", { name: "Delete Group", exact: true }).click();
    await page.getByRole("button", { name: "Confirm deletion", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Realm Groups", exact: true })).toBeVisible();
    await expect(
      page.getByRole("heading", { name: updatedGroupName, exact: true, level: 1 }),
    ).toHaveCount(0);
  }
  await page.goto(resourceUrl);
  await page.getByRole("link", { name: "Edit Resource Server", exact: true }).click();
  await expect(page.getByLabel("Resource Name", { exact: true })).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("navigation", { name: "breadcrumb" }).locator('[aria-current="page"]'),
  ).toHaveText("Edit");
  await page.getByLabel("Resource Name", { exact: true }).fill("Updated Browser API");
  await page.getByRole("button", { name: "Save Resource Server", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Updated Browser API", exact: true, level: 1 }),
  ).toBeVisible();
  await page.goto(scopeUrl);
  await page.getByRole("link", { name: "Edit Scope", exact: true }).click();
  await expect(page.getByLabel("Edit Scope Description", { exact: true })).toBeVisible();
  await page.reload();
  await page
    .getByLabel("Edit Scope Description", { exact: true })
    .fill("Updated scope description");
  await page.getByRole("button", { name: "Save Scope", exact: true }).click();
  await expect(page.getByText("Updated scope description", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Delete Scope", exact: true }).click();
  await page.getByRole("button", { name: "Confirm Delete Scope", exact: true }).click();
  await expect(
    page.getByRole("alert").filter({ hasText: "remove this scope from every Client and Role" }),
  ).toBeVisible();
  await page.goto(`${realmUrl}/clients/${spaId}`);
  await page.getByRole("button", { name: "Revoke Scope", exact: true }).click();
  await expect(page.getByRole("button", { name: "Revoke Scope", exact: true })).toHaveCount(0);
  await page.goto(scopeUrl);
  await page.getByRole("button", { name: "Delete Scope", exact: true }).click();
  await page.getByRole("button", { name: "Confirm Delete Scope", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Scopes", exact: true })).toBeVisible();
  await page.goto(resourceUrl);
  await expect(page.getByText("No scopes defined.", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Delete Resource Server", exact: true }).click();
  await page.getByRole("button", { name: "Confirm deletion", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Resource Servers", exact: true, level: 1 }),
  ).toBeVisible();
  await expect(page.locator(`a[href="${new URL(resourceUrl).pathname}"]`)).toHaveCount(0);
  await page.goto(userUrl);
  const updatedName = `Updated ${realmUserName}`;
  await page.getByRole("link", { name: "Edit Realm User", exact: true }).click();
  await expect(page.getByLabel("Display Name", { exact: true })).toBeVisible();
  await page.reload();
  await page.getByLabel("Display Name", { exact: true }).fill(updatedName);
  await page.getByRole("button", { name: "Save Realm User", exact: true }).click();
  await expect(page.getByRole("heading", { name: updatedName, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Add Identifier", exact: true }).click();
  await page.getByRole("combobox", { name: "Identifier Type", exact: true }).click();
  await page.getByRole("option", { name: "Username", exact: true }).click();
  const username = `browser-${randomUUID().slice(0, 8)}`;
  await page.getByLabel("Identifier Value", { exact: true }).fill(username);
  await page
    .getByRole("dialog")
    .getByRole("button", { name: "Add Identifier", exact: true })
    .click();
  await page.keyboard.press("Escape");
  await expect(page.getByText(username, { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Edit Realm User", exact: true }).click();
  await page.getByRole("combobox", { name: "User Status", exact: true }).click();
  await page.getByRole("option", { name: "Disabled", exact: true }).click();
  await page.getByRole("button", { name: "Save Realm User", exact: true }).click();
  await expect(page.getByText("Status: disabled", { exact: true })).toBeVisible();
  const disabledLogin = await context.request.post(
    `${process.env.API_URL}/realm/${new URL(realmUrl).pathname.split("/").at(-1)}/authenticate`,
    { data: { email: realmEmail, password: realmPassword } },
  );
  expect(disabledLogin.status()).toBe(401);
  await page.getByRole("link", { name: "Edit Realm User", exact: true }).click();
  await page.getByRole("combobox", { name: "User Status", exact: true }).click();
  await page.getByRole("option", { name: "Active", exact: true }).click();
  await page.getByRole("button", { name: "Save Realm User", exact: true }).click();
  await expect(page.getByText("Status: active", { exact: true })).toBeVisible();
  const activeLogin = await context.request.post(
    `${process.env.API_URL}/realm/${new URL(realmUrl).pathname.split("/").at(-1)}/authenticate`,
    { data: { email: realmEmail, password: realmPassword } },
  );
  expect(activeLogin.status()).toBe(200);
  await page.reload();
  await expect(page.getByRole("heading", { name: updatedName, exact: true })).toBeVisible();
  await expect(page.getByText(username, { exact: true })).toBeVisible();
  await page.goto(`${realmUrl}/users/rusr_missing_migration_fixture`);
  await expect(page.getByRole("heading", { name: "Page Not Found", exact: true })).toBeVisible();

  // New assets with no assignments exercise retirement in both deployment modes.
  await page.goto(`${realmUrl}/users/new`);
  const disposableName = `Delete User ${randomUUID().slice(0, 8)}`;
  await page.getByLabel("Display Name", { exact: true }).fill(disposableName);
  await page.getByLabel("Email", { exact: true }).fill(`delete-${randomUUID()}@example.test`);
  await page.getByRole("button", { name: "Create Realm User", exact: true }).click();
  await expect(page.getByRole("heading", { name: disposableName, exact: true })).toBeVisible();
  const disposableUrl = page.url();
  await page.getByRole("button", { name: "Delete User", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toContainText(disposableName);
  const deletionViewport = page.viewportSize();
  for (const width of [1440, 375]) {
    await page.setViewportSize({ width, height: 900 });
    await page.screenshot({
      path: `/tmp/deletion-${process.env.AUTH360_DEPLOYMENT_MODE ?? "fixture"}-${width}.png`,
    });
  }
  if (deletionViewport) await page.setViewportSize(deletionViewport);
  await expect(page.getByRole("button", { name: "Cancel", exact: true })).toBeFocused();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("heading", { name: disposableName, exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Delete User", exact: true }).click();
  await page.getByRole("button", { name: "Confirm deletion", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Realm Users", exact: true, level: 1 }),
  ).toBeVisible();
  await page.goto(disposableUrl);
  await expect(page.getByRole("heading", { name: "Page Not Found", exact: true })).toBeVisible();

  await page.goto(`${realmUrl}/clients/new`);
  await page.getByLabel("Client Name", { exact: true }).fill("Disposable Client");
  await page
    .getByLabel("Callback URI", { exact: true })
    .fill("https://disposable.example.test/callback");
  await page.getByRole("button", { name: "Create Client", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Disposable Client", exact: true, level: 1 }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Delete Client", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toContainText("Disposable Client");
  await page.getByRole("button", { name: "Confirm deletion", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "OAuth Clients", exact: true, level: 1 }),
  ).toBeVisible();
  expect(errors).toEqual([]);
});
