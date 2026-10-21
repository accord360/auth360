import { expect, test } from "./security-fixture";

test("signing configuration failures remain actionable and retryable", async ({ page }) => {
  test.skip(
    process.env.WEB_TEST_SIGNING_DISABLED !== "true",
    "Requires a local API fixture with signing generation disabled.",
  );
  await page.goto("/login");
  await page.getByLabel("Email", { exact: true }).fill(process.env.AUTH360_E2E_STANDALONE_EMAIL!);
  await page
    .getByLabel("Password", { exact: true })
    .fill(process.env.AUTH360_E2E_STANDALONE_PASSWORD!);
  await page.getByRole("button", { name: "Log In", exact: true }).click();
  await page.getByRole("link", { name: "Open Realm", exact: true }).click();
  const item = page.getByRole("heading", { name: "signing key", exact: true }).locator("../..");
  if (process.env.WEB_TEST_SIGNING_AUTHORITY !== "true") {
    await expect(item).toContainText("blocked");
    await expect(
      page.getByRole("button", { name: "Activate Signing Key", exact: true }),
    ).toHaveCount(0);
    return;
  }
  await page.getByRole("button", { name: "Activate Signing Key", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("configure the signing backend");
  await expect(
    page.getByRole("button", { name: "Activate Signing Key", exact: true }),
  ).toBeEnabled();
  await expect(item).toContainText("incomplete");
  await page.getByRole("button", { name: "Activate Signing Key", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("configure the signing backend");
});
