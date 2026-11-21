import { expect, test } from "@playwright/test";

test("native registration, independent RP consent, rotation, UserInfo and logout", async ({
  page,
  context,
  request,
}) => {
  const ui = process.env.CUSTOMER_PROTOCOL_UI!;
  await page.goto(`${ui}/register`);
  await page.getByLabel("Email").fill("browser@example.test");
  await page.getByLabel("Name").fill("Browser customer");
  await page.getByLabel("Password").fill("browser secret canary password");
  await page.getByRole("button", { name: "Register", exact: true }).click();
  await expect(page.getByRole("heading")).toHaveText("Check your email");
  let activation = "";
  await expect
    .poll(
      async () => {
        const html = await (await request.get(`${ui}/fixture-mail`)).text();
        activation = html.match(/http:\/\/[^<]+\/activation\?token=[^<]+/)?.[0] ?? "";
        return Boolean(activation);
      },
      { timeout: 20000 },
    )
    .toBe(true);
  await page.goto(activation);
  await page.getByRole("button", { name: "Activate", exact: true }).click();
  await expect(page.getByRole("heading")).toHaveText("Activated");
  await page.getByRole("link", { name: "Open relying party" }).click();
  await page.getByLabel("Email").fill("browser@example.test");
  await page.getByLabel("Password").fill("browser secret canary password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Independent RP — openid email")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByRole("heading")).toHaveText("Signed in");
  for (const [action, heading] of [
    ["Refresh", "Refreshed"],
    ["UserInfo", "UserInfo verified"],
  ]) {
    await page.getByRole("button", { name: action, exact: true }).click();
    await expect(page.getByRole("heading")).toHaveText(heading);
    await page.getByRole("link", { name: "Dashboard" }).click();
  }
  const html = await page.content();
  expect(html).not.toMatch(
    /browser secret canary|access_token|refresh_token|id_token|client_secret|code_verifier|<script/i,
  );
  const state = await context.storageState();
  expect(state.origins).toEqual([]);
  expect(state.cookies.every((cookie) => cookie.httpOnly)).toBe(true);
  await page.getByRole("button", { name: "Logout", exact: true }).click();
  await expect(page.getByRole("heading")).toHaveText("Signed out");
});
