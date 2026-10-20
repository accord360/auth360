import { expect, test } from "./security-fixture";

test("landing content is server rendered and preferences work after hydration", async ({
  page,
  request,
}) => {
  const response = await request.get("/");
  expect(response.status()).toBe(200);
  expect(await response.text()).toContain("One Place to Secure Your Applications.");
  const manifest = await (await request.get("/assets/web/site.webmanifest")).json();
  expect(manifest.name).toBe("Auth360");
  for (const icon of [...manifest.icons, { src: "/assets/web/apple-touch-icon.png" }]) {
    expect((await request.get(icon.src)).status()).toBe(200);
  }
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(
    "One Place to Secure Your Applications.",
  );
  await page.getByRole("button", { name: "Choose Next Palette", exact: false }).click();
  await expect(page.locator("html")).toHaveAttribute("data-palette", "indigo");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-palette", "indigo");
  expect(errors).toEqual([]);
});

test("unknown routes render a useful not-found page", async ({ page }) => {
  const response = await page.goto("/missing-page");
  expect(response?.status()).toBe(404);
  await expect(page.getByRole("heading", { name: "Page Not Found" })).toBeVisible();
});

test("signup fields expose associated validation feedback", async ({ page }) => {
  if (process.env.WEB_TEST_MODE === "standalone") {
    await page.goto("/register");
    await expect(page.getByRole("heading", { name: "Log In", exact: true })).toBeVisible();
    await expect(page.getByLabel("Tenant Name", { exact: true })).toHaveCount(0);
    return;
  }
  await page.goto("/register");
  const password = page.getByLabel("Password", { exact: true });
  await password.fill("short");
  await expect(password).toHaveAttribute("aria-invalid", "true");
  await expect(password).toHaveAttribute("aria-describedby", "password-error");
  await expect(page.locator("#password-error")).toHaveAttribute("role", "alert");
  await expect(page.locator("#password-error")).toContainText("12");
  await password.fill("Synthetic-valid-password-Aa1!");
  await expect(password).toHaveAttribute("aria-invalid", "false");
  await expect(page.locator("#password-error")).toHaveCount(0);
});
