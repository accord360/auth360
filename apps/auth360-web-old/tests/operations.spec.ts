import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { Page } from "@playwright/test";
import { expect, test } from "./security-fixture";

async function login(page: Page, email: string, password: string) {
  await page.goto("/login");
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Log In", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Management Console", exact: true }),
  ).toBeVisible();
}
test("operational summaries, session revocation and persistent notification read state", async ({
  page,
  browser,
  baseURL,
}) => {
  test.setTimeout(120_000);
  const standalone = process.env.WEB_TEST_MODE === "standalone";
  const log = process.env.AUTH360_E2E_API_LOG;
  test.skip(!log, "Requires isolated API fixtures.");
  let email = process.env.AUTH360_E2E_STANDALONE_EMAIL!;
  let password = process.env.AUTH360_E2E_STANDALONE_PASSWORD!;
  if (standalone) await login(page, email, password);
  else {
    email = `operations-${randomUUID()}@example.test`;
    password = `Synthetic-${randomUUID()}-Aa1!`;
    await page.goto("/register");
    await page.getByLabel("Your Name", { exact: true }).fill("Operations Owner");
    await page.getByLabel("Email", { exact: true }).fill(email);
    await page.getByLabel("Tenant Name", { exact: true }).fill("Operations Tenant");
    await page.getByLabel("Password", { exact: true }).fill(password);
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
    await page.goto(`/signup?token=${token}`);
  }
  await page.goto("/console");
  await expect(page.getByRole("region", { name: "Resource summaries" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recent Activity", exact: true })).toHaveCount(0);
  await page.getByRole("link", { name: "View audit logs", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Audit events", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Previous page", exact: true })).toBeDisabled();
  // The new projections and bell are present in initial HTML with JavaScript disabled.
  const staticContext = await browser.newContext({
    baseURL,
    javaScriptEnabled: false,
    storageState: await page.context().storageState(),
  });
  try {
    const staticPage = await staticContext.newPage();
    await staticPage.goto("/account/sessions");
    await expect(
      staticPage.getByRole("heading", { name: "My Sessions", exact: true }),
    ).toBeVisible();
    await expect(staticPage.getByRole("cell", { name: /This session/ })).toBeVisible();
  } finally {
    await staticContext.close();
  }
  const second = await browser.newContext({ baseURL });
  try {
    const secondPage = await second.newPage();
    await login(secondPage, email, password);
    const cookie = (await second.cookies()).find(
      (cookie) => cookie.name === "auth360_management_session",
    );
    expect(cookie).toBeDefined();
    const result = await page.request.get(`${process.env.API_URL}/account/sessions`, {
      headers: { Cookie: `auth360_management_session=${cookie!.value}` },
    });
    expect(result.ok()).toBe(true);
    const sessions = (await result.json()) as { items: Array<{ id: string; current: boolean }> };
    const target = sessions.items.find((item) => item.current)!.id;
    await page.goto("/account/sessions");
    const row = page.locator(`[data-session-id="${target}"]`);
    await row.getByRole("button", { name: "Revoke Session", exact: true }).click();
    await expect(page.getByRole("alertdialog")).toBeVisible();
    await page.getByRole("button", { name: "Confirm Revoke", exact: true }).click();
    await expect(row).toContainText("Revoked");
    await secondPage.goto("/console");
    await expect(secondPage.getByRole("heading", { name: "Log In", exact: true })).toBeVisible();
    await page.goto("/account/notifications");
    await expect(page.getByRole("heading", { name: "Notifications", exact: true })).toBeVisible();
    // Another request may still hold the bounded SKIP LOCKED delivery batch.
    // Exercise the explicit refresh control until committed notices are visible.
    await expect
      .poll(
        async () => {
          const notices = page.getByText("Security activity recorded", { exact: true });
          if ((await notices.count()) === 0)
            await page.getByRole("button", { name: "Refresh Notifications", exact: true }).click();
          return notices.count();
        },
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);
    const ownCookie = (await page.context().cookies()).find(
      (cookie) => cookie.name === "auth360_management_session",
    )!;
    const inbox = await page.request.get(`${process.env.API_URL}/account/notifications`, {
      headers: { Cookie: `auth360_management_session=${ownCookie.value}` },
    });
    const notices = (await inbox.json()) as {
      items: Array<{ id: string; href: string; kind: string }>;
    };
    const noticeId = notices.items.find(
      (notice) => notice.kind === "security" && notice.href === "/account/sessions",
    )!.id;
    const notice = page.locator(`[data-notification-id="${noticeId}"]`);
    await notice.getByRole("button", { name: "Mark Read", exact: true }).click();
    await expect(notice.getByText("Read", { exact: true })).toBeVisible();
    await page.reload();
    await expect(notice.getByText("Read", { exact: true })).toBeVisible();
    const safeLinks = await page
      .locator("#console-content ul a")
      .evaluateAll((links) =>
        links.every((link) => new URL((link as HTMLAnchorElement).href).origin === location.origin),
      );
    expect(safeLinks).toBe(true);
    await page.getByRole("button", { name: "Account Menu", exact: true }).click();
    await page.getByRole("menuitem", { name: "Log Out", exact: true }).click();
    await login(page, email, password);
    await page.goto("/account/notifications");
    await expect(notice.getByText("Read", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: /^Notifications:/ }).focus();
    await page.keyboard.press("Enter");
    await expect(
      page.getByRole("menuitem", { name: "Open Notification Inbox", exact: true }),
    ).toBeVisible();
    await page.keyboard.press("Escape");
  } finally {
    await second.close();
  }
});
