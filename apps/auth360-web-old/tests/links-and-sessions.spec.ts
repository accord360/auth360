import { randomUUID } from "node:crypto";
import { expect, test } from "./security-fixture";

for (const state of ["expired", "revoked"] as const) {
  test(`real ${state} management sessions cannot render protected content`, async ({
    page,
    context,
    baseURL,
  }) => {
    const handle = process.env[`AUTH360_E2E_${state.toUpperCase()}_MANAGEMENT_SESSION`];
    test.skip(
      !handle,
      "Run through scripts/web-browser-journey.py to prepare real API session fixtures.",
    );
    await context.addCookies([
      {
        name: "auth360_management_session",
        value: handle!,
        url: baseURL!,
        httpOnly: true,
        sameSite: "Lax",
      },
    ]);
    await page.goto("/console");
    await expect(page.getByRole("heading", { name: "Log In", exact: true })).toBeVisible();
    const html = await page.content();
    expect(html).not.toContain(handle!);
    expect(html).not.toContain("Journey User");
    expect(html).not.toContain("$tsr");
  });
}

test("verification links issued before Start launches retain success and indistinguishable failure behavior", async ({
  page,
  request,
}) => {
  test.skip(process.env.WEB_TEST_MODE === "standalone", "Signup belongs to managed deployments.");
  const valid = process.env.AUTH360_E2E_VALID_SIGNUP_TOKEN;
  const expired = process.env.AUTH360_E2E_EXPIRED_SIGNUP_TOKEN;
  test.skip(
    !valid || !expired,
    "Requires API-created link fixtures from the Python browser harness.",
  );
  await page.goto(`/signup?token=${encodeURIComponent(valid!)}`);
  await expect(page.getByRole("heading", { name: "Tenants", exact: true })).toBeVisible();
  await expect(page.locator("[data-console-footer]")).toContainText("valid-signup-");
  const locations = [];
  for (const token of [valid!, expired!, "malformed"]) {
    const response = await request.get(`/signup?token=${encodeURIComponent(token)}`, {
      maxRedirects: 0,
    });
    expect(response.status()).toBe(303);
    locations.push(response.headers().location);
    expect(await response.text()).not.toContain(token);
  }
  expect(new Set(locations).size).toBe(1);
  expect(locations[0]).toBe("/login?error=verification_link");
});

test("recovery links issued before Start launches remain non-hydrated and fail safely after use or expiry", async ({
  page,
  request,
  baseURL,
}) => {
  const valid = process.env.AUTH360_E2E_VALID_RECOVERY_TOKEN;
  const expired = process.env.AUTH360_E2E_EXPIRED_RECOVERY_TOKEN;
  test.skip(
    !valid || !expired,
    "Requires API-created link fixtures from the Python browser harness.",
  );
  const password = `Existing-link-${randomUUID()}-Aa1!`;
  const initial = await request.get(`/recover?token=${encodeURIComponent(valid!)}`);
  const html = await initial.text();
  expect(html).not.toContain("$tsr");
  expect(html).not.toContain('type="module"');
  expect(html).toContain('data-slot="field"');
  await page.goto(`/recover?token=${encodeURIComponent(valid!)}`);
  await page.getByLabel("New Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Set Password", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Your Password Has Been Set", exact: true }),
  ).toBeVisible();
  const failureBodies = [];
  for (const token of [valid!, expired!, "malformed"]) {
    const response = await request.post("/recover", {
      headers: { Origin: baseURL!, "Sec-Fetch-Site": "same-origin" },
      form: { token, password },
    });
    const body = await response.text();
    failureBodies.push(body);
    expect(body).not.toContain(token);
    expect(body).not.toContain(password);
    expect(body).not.toContain("$tsr");
    expect(body).not.toContain('type="module"');
  }
  expect(new Set(failureBodies).size).toBe(1);
});

test("web readiness follows API readiness while liveness remains independent", async ({
  request,
}) => {
  test.skip(!process.env.AUTH360_E2E_API_LOG, "Requires a running isolated API fixture.");
  const upstream = await request.get(`${process.env.API_URL}/ready`);
  const readiness = await request.get("/ready");
  expect(readiness.status()).toBe(upstream.ok() ? 200 : 503);
  expect((await request.get("/health")).status()).toBe(200);
  expect(readiness.headers()["cache-control"]).toBe("no-store");
});
