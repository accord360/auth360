import { expect, test } from "@playwright/test";

test("local reference renders and sends a same-origin probe", async ({ page, baseURL }) => {
  if (!baseURL) throw new Error("Use scripts/customer-docs-smoke.py");
  const externalRequests: string[] = [];
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", (route) => {
    const url = route.request().url();
    if (new URL(url).origin !== new URL(baseURL).origin) {
      externalRequests.push(url);
      return route.abort();
    }
    return route.continue();
  });
  await page.goto("/docs");
  await expect(
    page.getByRole("heading", { name: "Customer Identity API", exact: true }),
  ).toBeVisible();
  await page
    .getByRole("button", { name: /test request/i })
    .first()
    .click();
  const response = page.waitForResponse(
    (response) => response.url().endsWith("/health/live") && response.status() === 200,
  );
  await page.getByRole("button", { name: /^Send get request to/i }).click();
  expect(await (await response).json()).toEqual({ status: "alive" });
  expect(externalRequests).toEqual([]);
  expect(errors).toEqual([]);
});
