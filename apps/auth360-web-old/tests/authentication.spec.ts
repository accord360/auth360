import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { expect, test } from "./security-fixture";

test("protected deep links redirect to a non-hydrated login page", async ({ page, request }) => {
  await page.goto("/console");
  await expect(page.getByRole("heading", { name: "Log In", exact: true })).toBeVisible();
  const response = await request.get("/login");
  const html = await response.text();
  expect(html).not.toContain("$tsr");
  expect(html).not.toContain('type="module"');
  expect(html).toContain('data-slot="field"');
  expect(response.headers()["cache-control"]).toBe("no-store");
  const rejected = await request.post("/auth/authenticate", {
    headers: { Origin: "https://untrusted.example", "Sec-Fetch-Site": "cross-site" },
    form: { email: "synthetic@example.test", password: "synthetic" },
  });
  expect(rejected.status()).toBe(403);
});

test("signup verification, login, SSR identity, and logout use the existing API", async ({
  page,
  context,
}) => {
  test.skip(process.env.WEB_TEST_MODE === "standalone", "Managed signup is not a standalone flow.");
  const log = process.env.AUTH360_E2E_API_LOG;
  test.skip(!log, "Set AUTH360_E2E_API_LOG to the isolated local API communication log.");
  const browserErrors: string[] = [];
  page.on("pageerror", (error) => browserErrors.push(error.message));
  const email = `web-${randomUUID()}@example.test`;
  const password = `Synthetic-${randomUUID()}-Aa1!`;
  await page.goto("/register");
  await page.getByLabel("Your Name", { exact: true }).fill("Web Migration User");
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Tenant Name", { exact: true }).fill("Web Migration Tenant");
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create Account", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Check your email");
  let token: string | undefined;
  await expect
    .poll(async () => {
      const lines = (await readFile(log!, "utf8")).split("\n");
      token = lines
        .reverse()
        .find((line) => line.includes(`recipient=${email} `))
        ?.match(/token=([A-Za-z0-9_.-]+)/)?.[1];
      return Boolean(token);
    })
    .toBe(true);
  await page.goto(`/signup?token=${encodeURIComponent(token!)}`);
  await expect(page.getByRole("heading", { name: "Tenants", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Web Migration Tenant", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Web Migration Tenant", exact: true }),
  ).toBeVisible();
  const tenantUrl = page.url();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Realms", exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Create Realm", exact: true }).click();
  await expect(page.getByLabel("Realm Name", { exact: true })).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("navigation", { name: "breadcrumb" }).locator('[aria-current="page"]'),
  ).toHaveText("Create");
  await expect(
    page
      .getByRole("navigation", { name: "Console", exact: true })
      .getByRole("link", { name: "Realms", exact: true }),
  ).toHaveAttribute("aria-current", "page");
  await page.getByLabel("Realm Name", { exact: true }).fill("Browser Journey Realm");
  await page.getByLabel("Realm Slug", { exact: true }).fill(`web-${randomUUID().slice(0, 8)}`);
  await page.getByRole("button", { name: "Create Realm", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Browser Journey Realm", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Active Realm", exact: true })).toHaveText(
    "Browser Journey Realm",
  );
  await expect(
    page.getByRole("link", { name: "Realm settings", exact: true }).first(),
  ).toBeVisible();
  await expect(page.getByRole("heading", { name: "Setup readiness" })).toBeVisible();
  await page.reload();
  await expect(
    page.getByRole("heading", { name: "Browser Journey Realm", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Back to Tenant" }).click();
  await expect(page).toHaveURL(tenantUrl);
  await expect(page.getByRole("link", { name: /Browser Journey Realm/ })).toBeVisible();
  await page.getByRole("link", { name: "View All Realms", exact: true }).click();
  await expect(page.getByLabel("Search by Name", { exact: true })).toBeVisible();
  await page.reload();
  await page.getByLabel("Search by Name", { exact: true }).fill("missing-realm");
  await page.getByRole("button", { name: "Apply Filters", exact: true }).click();
  await expect(page.getByRole("cell", { name: /No matching resources/ })).toBeVisible();
  await page.reload();
  await expect(page.getByLabel("Search by Name", { exact: true })).toHaveValue("missing-realm");
  await page.getByRole("link", { name: "Clear Filters", exact: true }).click();
  await expect(
    page.getByRole("link", { name: "Browser Journey Realm", exact: true }),
  ).toBeVisible();
  await page.goto("/tenants/tnt_inaccessible");
  await expect(page.getByRole("heading", { name: "Page Not Found" })).toBeVisible();
  await expect(page.getByText("Web Migration Tenant", { exact: true })).toHaveCount(0);
  const session = (await context.cookies()).find(
    (value) => value.name === "auth360_management_session",
  );
  expect(session?.httpOnly).toBe(true);
  await page.goto("/console");
  await expect(page.getByRole("heading", { name: "Management Console" })).toBeVisible();
  await expect(page.locator("[data-console-footer]")).toContainText(email);
  const html = await (await context.request.get("/console")).text();
  expect(html).toContain("Web Migration User");
  expect(html).not.toContain(session!.value);
  expect(html).not.toContain(password);
  await page.getByRole("button", { name: "Account Menu", exact: true }).click();
  await page.getByRole("menuitem", { name: "Log Out", exact: true }).click();
  await page.getByRole("button", { name: "Log Out", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Log In", exact: true })).toBeVisible();
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Log In", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Management Console" })).toBeVisible();
  expect(browserErrors).toEqual([]);
});
