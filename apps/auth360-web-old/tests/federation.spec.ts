import { randomUUID } from "node:crypto";
import { expect, test } from "./security-fixture";

for (const plane of ["management", "realm"] as const) {
  for (const policy of ["enroll", "policy"] as const) {
    test(`${plane} external-only account ${policy === "enroll" ? "persists and resolves its password reminder" : "suppresses password enrollment under SSO policy"}`, async ({
      page,
      context,
      baseURL,
      request,
    }) => {
      const handle =
        process.env[`AUTH360_E2E_${plane.toUpperCase()}_${policy.toUpperCase()}_SESSION`];
      const realm = process.env.AUTH360_E2E_FEDERATION_REALM;
      test.skip(
        !handle || !realm,
        "Requires the disposable federation fixtures in the Python browser harness.",
      );
      const name = plane === "management" ? "auth360_management_session" : "auth360_realm_session";
      await context.addCookies([
        { name, value: handle!, url: baseURL!, httpOnly: true, sameSite: "Lax" },
      ]);
      const path =
        plane === "management" ? "/account/security" : `/account/realm/${realm}/security`;
      await page.goto(path);
      await expect(
        page.getByRole("heading", { name: "Account security", exact: true }),
      ).toBeVisible();
      expect(await page.content()).not.toContain("$tsr");
      expect(await page.content()).not.toContain(handle!);
      if (policy === "policy") {
        await expect(
          page.getByText("Your sign-in policy does not permit local passwords."),
        ).toBeVisible();
        await expect(page.getByLabel("New password", { exact: true })).toHaveCount(0);
        const rejected = await request.post(path, {
          headers: {
            Cookie: `${name}=${handle}`,
            Origin: baseURL!,
            "Sec-Fetch-Site": "same-origin",
          },
          form: { action: "password", password: `Rejected-${randomUUID()}-Aa1!` },
        });
        expect(await rejected.text()).not.toContain("A local password is enrolled");
      } else {
        await expect(page.getByRole("status")).toContainText("Set up a password");
        await page.getByRole("link", { name: "Link another account" }).click();
        await expect(page.getByRole("heading", { name: "Link a sign-in account" })).toBeVisible();
        await page.goBack();
        await expect(page.getByRole("status")).toContainText("Set up a password");
        const password = `Enrolled-${randomUUID()}-Aa1!`;
        await page.getByLabel("New password", { exact: true }).focus();
        await expect(page.getByLabel("New password", { exact: true })).toBeFocused();
        await page.getByLabel("New password", { exact: true }).fill(password);
        await page.getByRole("button", { name: "Set password", exact: true }).click();
        await expect(page.getByText("A local password is enrolled.")).toBeVisible();
        await page.reload();
        await expect(page.getByRole("status")).toHaveCount(0);
        expect(await page.content()).not.toContain(password);
      }
    });
  }
}

test("Realm provider administration uses authorized native forms and immutable trust metadata", async ({
  page,
  context,
  baseURL,
}, testInfo) => {
  const handle = process.env.AUTH360_E2E_PROVIDER_ADMIN_SESSION;
  const base = process.env.AUTH360_E2E_PROVIDER_BASE;
  test.skip(!handle || !base, "Requires the disposable provider administrator fixture.");
  await context.addCookies([
    {
      name: "auth360_management_session",
      value: handle!,
      url: baseURL!,
      httpOnly: true,
      sameSite: "Lax",
    },
  ]);
  await page.goto(`${base}/new`);
  await expect(page.getByRole("heading", { name: "Add a sign-in provider" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Console", exact: true })).toBeVisible();
  for (const width of [1440, 375]) {
    await page.setViewportSize({ width, height: 1000 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(
      true,
    );
    await page.screenshot({
      path: testInfo.outputPath(`provider-setup-${width}.png`),
      fullPage: true,
    });
  }
  await page.setViewportSize({ width: 1440, height: 1000 });
  const name = `Provider ${randomUUID()}`;
  await page.getByLabel("Display name", { exact: true }).fill(name);
  await page.getByLabel("Provider type", { exact: true }).selectOption("custom");
  await page.getByLabel("Issuer URL", { exact: true }).fill("https://provider.example");
  await page.getByLabel("Client ID", { exact: true }).fill("browser-client");
  await page.getByRole("button", { name: "Create provider", exact: true }).click();
  await page.getByRole("link", { name, exact: true }).click();
  await expect(page.getByLabel("Issuer URL", { exact: true })).toHaveAttribute("readonly", "");
  await expect(page.getByLabel("Client secret", { exact: true })).toHaveValue("");
  await expect(page.getByRole("navigation").first()).toBeVisible();
  expect(await page.content()).not.toContain(handle!);
});
