import { expect, test } from "./security-fixture";

test("unavailable upstream stays bounded, retryable and private", async ({
  page,
  context,
  request,
  baseURL,
}) => {
  test.skip(
    process.env.WEB_TEST_API_UNAVAILABLE !== "true",
    "Runs in the dedicated unavailable-upstream phase.",
  );
  expect((await request.get("/health")).status()).toBe(200);
  expect((await request.get("/ready")).status()).toBe(503);
  await context.addCookies([
    {
      name: "auth360_management_session",
      value: `mss.${"a".repeat(43)}`,
      url: baseURL!,
      httpOnly: true,
      sameSite: "Lax",
    },
  ]);
  await page.goto("/console");
  await expect(
    page.getByRole("heading", { name: "Unable to Load This Page", exact: true }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Try Again", exact: true })).toBeEnabled();
  const html = await page.content();
  expect(html).not.toContain(process.env.API_URL!);
  expect(html).not.toContain(`mss.${"a".repeat(43)}`);
  await page.goto("/login");
  await page.getByLabel("Email", { exact: true }).fill("unavailable@example.test");
  await page.getByLabel("Password", { exact: true }).fill("Synthetic-private-Aa1!");
  await page.getByRole("button", { name: "Log In", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Log In", exact: true })).toBeVisible();
  expect(await page.content()).not.toContain("Synthetic-private-Aa1!");
});
