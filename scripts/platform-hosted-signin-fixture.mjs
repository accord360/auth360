// Launched only by test-platform-hosted-signin.py against isolated fixture services.
import { chromium, expect } from "@playwright/test";
const identity = process.env.CUSTOMER_UI_PUBLIC_ORIGIN;
const platform = process.env.PLATFORM_FIXTURE_UI;
const directory = process.env.PLATFORM_FIXTURE_DIRECTORY;
const customer = `${identity}/identity-directories/${directory}`;
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto(`${platform}/auth/start`);
  await expect(page).toHaveURL(`${customer}/login`);
  await expect(
    page.getByRole("heading", { name: "Sign in to Auth360 platform", exact: true }),
  ).toBeVisible();
  await page.getByRole("link", { name: "Create an account", exact: true }).click();
  await expect(page).toHaveURL(`${customer}/signup`);
  await page.getByLabel("Display name", { exact: true }).fill("Platform Customer");
  await page.getByLabel("Email address", { exact: true }).fill("platform-customer@example.test");
  await page.getByLabel("Password", { exact: true }).fill("platform fixture customer password");
  await page.getByRole("button", { name: "Create account", exact: true }).click();
  let links = [];
  await expect
    .poll(
      async () => {
        links = await (await context.request.get(process.env.PLATFORM_FIXTURE_MAIL)).json();
        return links.length;
      },
      { timeout: 20000 },
    )
    .toBeGreaterThan(0);
  await page.goto(links.at(-1));
  await expect(page).not.toHaveURL(/token=/);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.goto(`${platform}/auth/start`);
  await expect(page).toHaveURL(`${customer}/login`);
  await page.getByRole("link", { name: "Forgot password?", exact: true }).click();
  await expect(page).toHaveURL(`${customer}/recovery`);
  await page.getByRole("link", { name: /sign in/i }).click();
  await expect(page).toHaveURL(`${customer}/login`);
  await page
    .getByLabel("Email address or username", { exact: true })
    .fill("platform-customer@example.test");
  await page.getByLabel("Password", { exact: true }).fill("platform fixture customer password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByRole("button", { name: "Allow access", exact: true }).click();
  await expect(page).toHaveURL(`${platform}/workspaces`, { timeout: 15000 });
  await expect(
    page.getByRole("heading", { name: "Your workspaces", level: 1, exact: true }),
  ).toBeVisible();
  await expect(
    page
      .locator("li p")
      .filter({ hasText: /^Personal workspace\s*·\s*owner$/ })
      .first(),
  ).toBeVisible();
  const cookies = await context.cookies();
  expect(cookies.find((cookie) => cookie.name === "auth360_platform_session")?.httpOnly).toBe(true);
  const html = await page.content();
  expect(html).not.toContain("platform fixture customer password");
  expect(html).not.toContain("access_token");
  if (process.env.PLATFORM_FIXTURE_SCREENSHOT)
    await page.screenshot({ path: process.env.PLATFORM_FIXTURE_SCREENSHOT, fullPage: true });
  await page.goto(`${identity}/admin/account`);
  await expect(page).toHaveURL(`${identity}/admin/login`);
  console.log(
    "Native signup/verification/help retained directory and OIDC continuation; real callback reached Personal workspace; administrator session stayed separate.",
  );
  await context.close();
} finally {
  await browser.close();
}
