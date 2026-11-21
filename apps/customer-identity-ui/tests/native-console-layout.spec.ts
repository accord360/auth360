import { test, expect } from "@playwright/test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ConsoleShell } from "@auth360/identity-core-ui";

// Exercise the shared shell independently of authentication-policy feature state.
// Native documents intentionally prohibit inline panel styles and run no scripts.
test("native console layout fills the viewport under strict CSP at wide and narrow widths", async ({
  page,
}) => {
  const mount = process.env.CUSTOMER_UI_TEST_MOUNT ?? "";
  await page.goto(mount + "/admin/login");
  const stylesheet = await page
    .locator('link[rel="stylesheet"]')
    .first()
    .evaluate((link) => (link as HTMLLinkElement).href);
  const shell = renderToStaticMarkup(
    createElement(ConsoleShell, {
      productName: "Customer Identity",
      brandHref: mount + "/",
      sidebar: createElement(
        "nav",
        { "aria-label": "Main navigation" },
        createElement("a", { href: mount + "/admin/identity-directories" }, "Directories"),
      ),
      breadcrumb: createElement("span", null, "Example directory"),
      children: createElement(
        "section",
        null,
        createElement("h1", null, "Authentication policy applied"),
        createElement(
          "p",
          null,
          "The reviewed requirement is active. Existing permissions and assignments still control access.",
        ),
        createElement(
          "a",
          { href: mount + "/admin/identity-directories" },
          "Return to authentication methods",
        ),
      ),
    }),
  );
  await page.setContent(
    `<!doctype html><html lang="en"><head><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'"><link rel="stylesheet" href="${stylesheet}"></head><body>${shell}</body></html>`,
  );
  for (const [width, height] of [
    [1704, 960],
    [390, 844],
  ]) {
    await page.setViewportSize({ width, height });
    const header = await page.locator(".console-topbar").boundingBox();
    const footer = await page.locator(".console-footer").boundingBox();
    const main = await page.locator(".console-main").boundingBox();
    expect(header!.x + header!.width).toBeCloseTo(width, 0);
    expect(footer!.x + footer!.width).toBeCloseTo(width, 0);
    expect(footer!.x).toBeCloseTo(header!.x, 0);
    expect(main!.x).toBeGreaterThanOrEqual(header!.x);
    expect(main!.x + main!.width).toBeLessThanOrEqual(width);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      width,
    );
    await expect(
      page.getByRole("heading", { name: "Authentication policy applied" }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: "Return to authentication methods" }),
    ).toBeVisible();
    await page.screenshot({
      path: test.info().outputPath(`native-console-${width}.png`),
      fullPage: true,
    });
  }
});
