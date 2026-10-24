import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { expect, test } from "./security-fixture";

test("console shell uses the viewport and preserves accessible context navigation", async ({
  page,
}, testInfo) => {
  test.setTimeout(90_000);
  const standalone = process.env.WEB_TEST_MODE === "standalone";
  if (standalone) {
    await page.goto("/login");
    await page.getByLabel("Email", { exact: true }).fill(process.env.AUTH360_E2E_STANDALONE_EMAIL!);
    await page
      .getByLabel("Password", { exact: true })
      .fill(process.env.AUTH360_E2E_STANDALONE_PASSWORD!);
    await page.getByRole("button", { name: "Log In", exact: true }).click();
  } else {
    const log = process.env.AUTH360_E2E_API_LOG;
    test.skip(!log, "Requires an isolated API fixture.");
    const email = `shell-${randomUUID()}@example.test`;
    await page.goto("/register");
    await page.getByLabel("Your Name", { exact: true }).fill("Shell Journey User");
    await page.getByLabel("Email", { exact: true }).fill(email);
    await page.getByLabel("Tenant Name", { exact: true }).fill("Shell Journey Tenant");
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
  }
  await page.goto("/console");
  await expect(
    page.getByRole("heading", { name: "Management Console", exact: true }),
  ).toBeVisible();
  for (const width of [375, 768, 1440, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    await expect(page.getByRole("navigation", { name: "breadcrumb", exact: true })).toBeVisible();
    await expect(
      page.locator("#console-content").getByRole("navigation", { name: "breadcrumb", exact: true }),
    ).toBeVisible();
    await expect(
      page.locator("header").getByRole("button", { name: "Account Menu", exact: true }),
    ).toHaveCount(0);
    const bounds = await page.locator("#console-content").evaluate((element) => {
      const rect = element.getBoundingClientRect();
      return {
        right: rect.right,
        breadcrumbLeft: element
          .querySelector("[data-console-location] nav")!
          .getBoundingClientRect().left,
        contentLeft: rect.left + parseFloat(getComputedStyle(element).paddingLeft),
        viewport: innerWidth,
        overflow: document.documentElement.scrollWidth > innerWidth,
      };
    });
    expect(Math.abs(bounds.right - bounds.viewport)).toBeLessThanOrEqual(width >= 768 ? 8 : 1);
    expect(bounds.overflow).toBe(false);
    expect(Math.abs(bounds.breadcrumbLeft - bounds.contentLeft)).toBeLessThanOrEqual(1);
    if (width >= 768) {
      const selected = page
        .getByRole("navigation", { name: "Console", exact: true })
        .getByRole("link", { name: "Overview", exact: true });
      await expect(selected).toHaveAttribute("aria-current", "page");
      await page.getByRole("heading", { name: "Management Console", exact: true }).hover();
      const colors = await selected.evaluate((element) => ({
        background: getComputedStyle(element).backgroundColor,
        foreground: getComputedStyle(element).color,
      }));
      await selected.hover();
      await expect
        .poll(() =>
          selected.evaluate((element) => ({
            background: getComputedStyle(element).backgroundColor,
            foreground: getComputedStyle(element).color,
          })),
        )
        .toEqual(colors);
    }
    if (width === 375) {
      await page.getByRole("button", { name: "Toggle Navigation", exact: true }).click();
      const navigation = page.getByRole("dialog");
      await expect(
        navigation.getByRole("navigation", { name: "Console", exact: true }),
      ).toBeVisible();
      await expect(navigation.getByRole("link", { name: "Overview", exact: true })).toBeVisible();
      if (!standalone) {
        await expect(
          navigation.getByRole("combobox", { name: "Active Tenant", exact: true }),
        ).toBeVisible();
        await expect(
          navigation.getByRole("combobox", { name: "Active Realm", exact: true }),
        ).toBeVisible();
      }
      await expect(
        navigation
          .locator("[data-console-footer]")
          .getByRole("button", { name: "Account Menu", exact: true }),
      ).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(navigation).toHaveCount(0);
      await expect(
        page.getByRole("button", { name: "Toggle Navigation", exact: true }),
      ).toBeFocused();
    }
    if ([375, 1440].includes(width))
      await page.screenshot({ path: testInfo.outputPath(`console-${width}.png`), fullPage: true });
  }
  await expect(
    page
      .locator('[data-slot="sidebar-container"] [data-console-footer]')
      .getByRole("button", { name: "Account Menu", exact: true }),
  ).toBeVisible();
  await page.setViewportSize({ width: 1440, height: 400 });
  const sidebarScroll = page.locator('[data-slot="sidebar-container"] [data-slot="scroll-area"]');
  await sidebarScroll.hover();
  const scrollbar = sidebarScroll.locator('[data-slot="scroll-area-scrollbar"]');
  await expect(scrollbar).toBeVisible();
  await expect(scrollbar).toHaveCSS("width", "4px");
  await expect(scrollbar.locator('[data-slot="scroll-area-thumb"]')).toHaveCSS("width", "2px");
  await page.mouse.wheel(0, 300);
  await expect
    .poll(() =>
      sidebarScroll
        .locator('[data-slot="scroll-area-viewport"]')
        .evaluate((element) => element.scrollTop),
    )
    .toBeGreaterThan(0);
  if (standalone) {
    const navigation = page.getByRole("navigation", { name: "Console", exact: true });
    const users = navigation.getByRole("link", { name: "Realm Users", exact: true });
    // Capture after bringing the target into view, so only navigation-induced
    // scrolling is measured, not Playwright's click preparation.
    await users.scrollIntoViewIfNeeded();
    const scrollViewport = sidebarScroll.locator('[data-slot="scroll-area-viewport"]');
    const before = await scrollViewport.evaluate((element) => element.scrollTop);
    await users.click();
    await expect(page.getByRole("heading", { name: "Realm Users", exact: true })).toBeVisible();
    await expect.poll(() => scrollViewport.evaluate((element) => element.scrollTop)).toBe(before);
    await page.goBack();
    await expect(
      page.getByRole("heading", { name: "Management Console", exact: true }),
    ).toBeVisible();
    await expect.poll(() => scrollViewport.evaluate((element) => element.scrollTop)).toBe(before);
  }
  if (!standalone)
    await expect(page.getByRole("combobox", { name: "Active Tenant", exact: true })).toBeVisible();
  await page.setViewportSize({ width: 1920, height: 900 });
  const resize = page.getByRole("separator", { name: "Resize Sidebar", exact: true });
  const handleBounds = await resize.boundingBox();
  const headerBounds = await page.locator('[data-slot="sidebar-inset"] > header').boundingBox();
  expect(handleBounds).not.toBeNull();
  expect(headerBounds).not.toBeNull();
  expect(handleBounds!.width).toBeLessThanOrEqual(4);
  expect(handleBounds!.y).toBeGreaterThanOrEqual(headerBounds!.y + headerBounds!.height);
  await resize.hover();
  await expect(resize).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  expect(await resize.evaluate((element) => getComputedStyle(element, "::after").width)).toBe(
    "1px",
  );
  await resize.focus();
  await page.keyboard.press("End");
  await expect(resize).toHaveAttribute("aria-valuenow", "400");
  await page.reload();
  await expect(resize).toHaveAttribute("aria-valuenow", "400");
  await resize.focus();
  await page.keyboard.press("Home");
  await expect(resize).toHaveAttribute("aria-valuenow", "256");
  await page.getByRole("button", { name: "Account Menu", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Log Out", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Account Menu", exact: true })).toBeFocused();
  await resize.focus();
  await page.keyboard.press("End");
  await page.evaluate(() => {
    localStorage.setItem("auth360-palette", "indigo");
    localStorage.setItem("auth360-theme", "dark");
  });
  // Leave the inline preference bootstrap enabled while preventing React hydration.
  await page.route("**/assets/**", (route) =>
    new URL(route.request().url()).pathname.endsWith(".js") ? route.abort() : route.continue(),
  );
  await page.reload();
  await expect(page.locator('[data-slot="sidebar-gap"]')).toHaveCSS("width", "400px");
  await expect(page.locator('[data-palette-name="indigo"]')).toBeVisible();
  await expect(page.getByRole("button", { name: "Use Light Mode", exact: true })).toBeVisible();
});
