import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { Page } from "@playwright/test";
import { expect, test } from "./security-fixture";
import { verifyThemeMatrix } from "./visual-helpers";

async function signup(page: Page, label: string, log: string) {
  const email = `management-${randomUUID()}@example.test`;
  const password = `Synthetic-${randomUUID()}-Aa1!`;
  await page.goto("/register");
  await page.getByLabel("Your Name", { exact: true }).fill(label);
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Tenant Name", { exact: true }).fill(`${label} Tenant`);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create Account", exact: true }).click();
  await expect(page.getByRole("status")).toContainText("Check your email");
  let token: string | undefined;
  await expect
    .poll(async () => {
      token = (await readFile(log, "utf8"))
        .split("\n")
        .reverse()
        .find((line) => line.includes(`recipient=${email} `))
        ?.match(/token=([A-Za-z0-9_.-]+)/)?.[1];
      return Boolean(token);
    })
    .toBe(true);
  await page.goto(`/signup?token=${encodeURIComponent(token!)}`);
  await page.getByRole("link", { name: `${label} Tenant`, exact: true }).click();
  await expect(page.getByRole("heading", { name: `${label} Tenant`, exact: true })).toBeVisible();
  return { email, password, tenantUrl: page.url() };
}

test("Tenant invitations, Groups, explicit resource-set grants and concurrent identities remain isolated", async ({
  page,
  browser,
  baseURL,
}) => {
  test.setTimeout(180_000);
  test.skip(process.env.WEB_TEST_MODE === "standalone", "Tenant administration is managed-only.");
  const log = process.env.AUTH360_E2E_API_LOG;
  test.skip(!log, "Requires the isolated API communication log.");
  const memberContext = await browser.newContext({ baseURL });
  const memberPage = await memberContext.newPage();
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  memberPage.on("pageerror", (error) => errors.push(error.message));
  try {
    const owner = await signup(page, "Management Owner", log!);
    await page.getByRole("link", { name: "Create Realm", exact: true }).click();
    await page.getByLabel("Realm Name", { exact: true }).fill("Scoped Management Realm");
    await page.getByLabel("Realm Slug", { exact: true }).fill(`scoped-${randomUUID().slice(0, 8)}`);
    await page.getByRole("button", { name: "Create Realm", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Scoped Management Realm", exact: true }),
    ).toBeVisible();
    const realmUrl = page.url();
    await page.goto(owner.tenantUrl);
    await page.getByRole("link", { name: "Create Realm", exact: true }).click();
    await page.getByLabel("Realm Name", { exact: true }).fill("Second Context Realm");
    await page.getByLabel("Realm Slug", { exact: true }).fill(`second-${randomUUID().slice(0, 8)}`);
    await page.getByRole("button", { name: "Create Realm", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Second Context Realm", exact: true }),
    ).toBeVisible();
    const secondRealmUrl = page.url();
    const navigation = page.getByRole("navigation", { name: "Console", exact: true });
    await page.evaluate(() => {
      (window as Window & { consoleNavigationMarker?: string }).consoleNavigationMarker =
        "retained";
    });
    await navigation.getByRole("link", { name: "Management Users", exact: true }).click();
    await expect(page.getByRole("combobox", { name: "Active Realm", exact: true })).toContainText(
      "Second Context Realm",
    );
    expect(
      await page.evaluate(
        () => (window as Window & { consoleNavigationMarker?: string }).consoleNavigationMarker,
      ),
    ).toBe("retained");
    await page.reload();
    await expect(page.getByRole("combobox", { name: "Active Realm", exact: true })).toContainText(
      "Second Context Realm",
    );
    await navigation.getByRole("link", { name: "Realm Overview", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Second Context Realm", exact: true }),
    ).toBeVisible();
    const serverRenderedContext = await browser.newContext({
      baseURL,
      javaScriptEnabled: false,
      storageState: await page.context().storageState(),
    });
    try {
      const staticPage = await serverRenderedContext.newPage();
      await staticPage.goto(`${owner.tenantUrl}/users`);
      await expect(
        staticPage.getByRole("combobox", { name: "Active Tenant", exact: true }),
      ).toContainText("Management Owner Tenant");
      await expect(
        staticPage.getByRole("combobox", { name: "Active Realm", exact: true }),
      ).toContainText("Second Context Realm");
    } finally {
      await serverRenderedContext.close();
    }
    await page.goto(`${secondRealmUrl}/resources/new`);
    await page.getByLabel("Resource Name", { exact: true }).fill("Unsaved Resource");
    await page.getByRole("combobox", { name: "Active Realm", exact: true }).click();
    await page.getByRole("option", { name: "Scoped Management Realm", exact: true }).click();
    await expect(page.getByRole("alertdialog")).toBeVisible();
    await page.getByRole("button", { name: "Keep Editing", exact: true }).click();
    await expect(page.getByLabel("Resource Name", { exact: true })).toHaveValue("Unsaved Resource");
    await navigation.getByRole("link", { name: "Management Users", exact: true }).click();
    await page.getByRole("button", { name: "Discard Changes", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Management Users", exact: true }),
    ).toBeVisible();
    await page.goto(realmUrl);
    await expect(page.getByRole("combobox", { name: "Active Realm", exact: true })).toBeEnabled();
    let finishRealmNavigation!: () => void;
    const realmGate = new Promise<void>((resolve) => {
      finishRealmNavigation = resolve;
    });
    await page.route(
      secondRealmUrl,
      async (route) => {
        await realmGate;
        await route.continue();
      },
      { times: 1 },
    );
    let realmContentCleared = false;
    page.on("console", (message) => {
      if (message.text() === "synthetic-context-cleared") realmContentCleared = true;
    });
    await page.evaluate(() => {
      const observer = new MutationObserver(() => {
        if (
          document.querySelector('[aria-busy="true"]') &&
          ![...document.querySelectorAll("h1")].some(
            (heading) => heading.textContent === "Scoped Management Realm",
          )
        ) {
          console.info("synthetic-context-cleared");
          observer.disconnect();
        }
      });
      observer.observe(document.body, { childList: true, subtree: true });
    });
    await page.getByRole("combobox", { name: "Active Realm", exact: true }).click();
    const selectingRealm = page
      .getByRole("option", { name: "Second Context Realm", exact: true })
      .click();
    try {
      // Observe the old document before navigation; browser calls themselves
      // wait for the new document and cannot inspect a deliberately held load.
      await expect.poll(() => realmContentCleared).toBe(true);
    } finally {
      finishRealmNavigation();
    }
    await selectingRealm;
    await expect(
      page.getByRole("heading", { name: "Second Context Realm", exact: true }),
    ).toBeVisible();
    const member = await signup(memberPage, "Management Member", log!);
    await page.goto(`${owner.tenantUrl}/users`);
    await page.getByRole("link", { name: "Invite Management User", exact: true }).click();
    await expect(page.getByLabel("Invitation Email", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByLabel("Invitation Email", { exact: true }).fill(member.email);
    await page.getByRole("button", { name: "Invite Management User", exact: true }).click();
    await expect(
      page.getByText("Tenant membership granted to the existing verified Management User.", {
        exact: true,
      }),
    ).toBeVisible();
    await page.getByRole("link", { name: "View Management Users", exact: true }).click();
    await page.getByRole("link", { name: "Management Member", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Management Member", exact: true }),
    ).toBeVisible();
    const memberUrl = page.url();
    await expect(page.getByText("No direct role grants.", { exact: true })).toBeVisible();
    await memberPage.goto(owner.tenantUrl);
    await expect(
      memberPage.getByRole("heading", { name: "Management Owner Tenant", exact: true }),
    ).toBeVisible();
    await expect(
      memberPage.getByText("You do not have permission to view this Tenant's Realms.", {
        exact: true,
      }),
    ).toBeVisible();
    const [ownerHtml, memberHtml] = await Promise.all([
      page
        .context()
        .request.get("/console")
        .then((response) => response.text()),
      memberContext.request.get("/console").then((response) => response.text()),
    ]);
    expect(ownerHtml).toContain(owner.email);
    expect(ownerHtml).not.toContain(member.email);
    expect(memberHtml).toContain(member.email);
    expect(memberHtml).not.toContain(owner.email);
    await page.goto(`${owner.tenantUrl}/resource-sets`);
    await verifyThemeMatrix(page);
    await page.getByRole("link", { name: "Create Resource Set", exact: true }).click();
    await expect(page.getByLabel("Resource Set Name", { exact: true })).toBeVisible();
    await page.reload();
    const createSet = page.locator("main");
    await createSet.getByRole("combobox", { name: "Resource Kind", exact: true }).click();
    await page.getByRole("option", { name: "Realm", exact: true }).click();
    await createSet.getByRole("combobox", { name: "Resource Selector", exact: true }).click();
    await page
      .getByRole("option", { name: "All Current and Future Resources of This Kind", exact: true })
      .click();
    await expect(createSet.getByRole("status")).toContainText("every current and future realm");
    await createSet.getByRole("button", { name: "Add Coverage Selector", exact: true }).click();
    await createSet.getByLabel("Resource Set Name", { exact: true }).fill("Every Realm Preview");
    await createSet
      .getByLabel("Resource Set Description", { exact: true })
      .fill("All current and future Realms");
    await createSet.getByRole("button", { name: "Create Resource Set", exact: true }).click();
    const setPanel = page
      .getByRole("heading", { name: "Every Realm Preview", exact: true })
      .locator("..");
    await expect(setPanel).toBeVisible();
    const setUrl = page.url();
    await page.reload();
    await setPanel.getByRole("button", { name: "Preview Resource Coverage", exact: true }).click();
    await expect(
      setPanel.getByText("Covers current and future resources of the selected kinds.", {
        exact: true,
      }),
    ).toBeVisible();
    await page.goto(`${owner.tenantUrl}/roles`);
    await page.getByRole("link", { name: "Create Custom Management Role", exact: true }).click();
    await expect(page.getByLabel("Management Role Code", { exact: true })).toBeVisible();
    await page.reload();
    const createRole = page.locator("main");
    await createRole.getByLabel("Management Role Code", { exact: true }).fill("realm_observer");
    await createRole.getByLabel("Management Role Name", { exact: true }).fill("Realm Observer");
    await createRole
      .getByLabel("Search Management Permissions", { exact: true })
      .fill("realm:read");
    await createRole.getByRole("checkbox", { name: /realm:read/ }).check();
    await expect(
      createRole.getByRole("button", { name: "Remove realm:read", exact: true }),
    ).toBeVisible();
    await createRole.getByRole("button", { name: "Create Management Role", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Realm Observer", exact: true })).toBeVisible();
    const roleUrl = page.url();
    await page.reload();
    await page.getByRole("link", { name: "Edit Management Role", exact: true }).click();
    await expect(page.getByLabel("Management Role Name", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByRole("button", { name: "Save Management Role", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Realm Observer", exact: true })).toBeVisible();
    await page.goto(setUrl);
    await page.getByRole("link", { name: "Edit Resource Set", exact: true }).click();
    await expect(page.getByLabel("Resource Set Name", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByRole("button", { name: "Save Resource Set", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Every Realm Preview", exact: true }),
    ).toBeVisible();
    await page.goto(memberUrl);
    await page.getByRole("button", { name: "Grant Management Role", exact: true }).click();
    await page.getByRole("button", { name: "Choose Role and Resource Set", exact: true }).click();
    await page.getByRole("combobox", { name: "Resource Set", exact: true }).click();
    await page.getByRole("option", { name: "Every Realm Preview", exact: true }).click();
    await expect(
      page.getByText("Includes every current and future resource of the selected kinds.", {
        exact: true,
      }),
    ).toBeVisible();
    await page.getByRole("combobox", { name: "Management Role", exact: true }).click();
    await page.getByRole("option", { name: /^Realm Observer ·/ }).click();
    await page.getByRole("button", { name: "Assign Role", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Revoke realm_observer Direct Grant", exact: true }),
    ).toBeVisible();
    await memberPage.reload();
    await expect(
      memberPage.getByRole("heading", { name: "Management Owner Tenant", exact: true }),
    ).toBeVisible();
    await expect(
      memberPage.getByText("You do not have permission to view this Tenant's Realms.", {
        exact: true,
      }),
    ).toBeVisible();
    await memberPage.goto(realmUrl);
    await expect(
      memberPage.getByRole("heading", { name: "Scoped Management Realm", exact: true }),
    ).toBeVisible();
    let releaseOldContext!: () => void;
    let oldResponseHeld = false;
    const oldContextGate = new Promise<void>((resolve) => {
      releaseOldContext = resolve;
    });
    const tenantId = new URL(owner.tenantUrl).pathname.split("/").at(-1)!;
    await memberPage.route("**/_serverFn/**", async (route) => {
      if (
        route.request().method() !== "GET" ||
        !decodeURIComponent(route.request().url()).includes(tenantId)
      )
        return route.continue();
      const response = await route.fetch();
      oldResponseHeld = true;
      await oldContextGate;
      await route.fulfill({ response }).catch(() => undefined);
    });
    await memberPage.reload();
    await expect(
      memberPage.getByRole("heading", { name: "Scoped Management Realm", exact: true }),
    ).toBeVisible();
    // Realm choices now arrive in SSR. Exercise a stale background refresh on focus.
    await memberPage.clock.install();
    await memberPage.clock.fastForward(31_000);
    await memberPage.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
    await expect.poll(() => oldResponseHeld).toBe(true);
    await memberPage.getByRole("combobox", { name: "Active Tenant", exact: true }).click();
    await memberPage.getByRole("option", { name: "Management Member Tenant", exact: true }).click();
    await expect(
      memberPage.getByRole("heading", { name: "Management Member Tenant", exact: true }),
    ).toBeVisible();
    releaseOldContext();
    await memberPage.unroute("**/_serverFn/**");
    await expect(
      memberPage.getByRole("heading", { name: "Scoped Management Realm", exact: true }),
    ).toHaveCount(0);
    await memberPage.goto(realmUrl);
    await page
      .getByRole("button", { name: "Revoke realm_observer Direct Grant", exact: true })
      .click();
    await expect(page.getByText("No direct role grants.", { exact: true })).toBeVisible();
    await memberPage.reload();
    await expect(
      memberPage.getByRole("heading", { name: "Page Not Found", exact: true }),
    ).toBeVisible();
    await page.goto(`${owner.tenantUrl}/groups`);
    await page.getByRole("link", { name: "Create Management Group", exact: true }).click();
    await expect(page.getByLabel("Group Name", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByLabel("Group Name", { exact: true }).fill("Management Reviewers");
    await page.getByLabel("Group Slug", { exact: true }).fill("management-reviewers");
    await page.getByRole("button", { name: "Create Management Group", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Management Reviewers", exact: true, level: 1 }),
    ).toBeVisible();
    const groupUrl = page.url();
    await page.getByRole("button", { name: "Add Management Member", exact: true }).click();
    await page.getByRole("combobox", { name: "Management User", exact: true }).click();
    await page.getByRole("option", { name: "Management Member", exact: true }).click();
    await page
      .getByRole("dialog")
      .getByRole("button", { name: "Add Management Member", exact: true })
      .click();
    await expect(
      page.getByRole("button", { name: "Remove Management Member", exact: true }),
    ).toBeVisible();
    await page.getByRole("button", { name: "Grant Management Role", exact: true }).click();
    await page.getByRole("button", { name: "Choose Role and Resource Set", exact: true }).click();
    await page.getByRole("combobox", { name: "Resource Set", exact: true }).click();
    await page.getByRole("option", { name: "Every Realm Preview", exact: true }).click();
    await page.getByRole("combobox", { name: "Management Role", exact: true }).click();
    await page.getByRole("option", { name: /^Realm Observer ·/ }).click();
    await page.getByRole("button", { name: "Assign Role", exact: true }).click();
    await expect(
      page.getByRole("button", { name: "Revoke realm_observer Group Grant", exact: true }),
    ).toBeVisible();
    await page.goto(memberUrl);
    await expect(page.getByText(/realm_observer · Inherited through/)).toContainText(
      "Management Reviewers",
    );
    await memberPage.reload();
    await expect(
      memberPage.getByRole("heading", { name: "Scoped Management Realm", exact: true }),
    ).toBeVisible();
    await page.goto(groupUrl);
    await page.getByRole("link", { name: "Edit Management Group", exact: true }).click();
    await expect(page.getByLabel("Group Name", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByRole("combobox", { name: "Group Status", exact: true }).click();
    await page.getByRole("option", { name: "Disabled", exact: true }).click();
    await page.getByRole("button", { name: "Save Management Group", exact: true }).click();
    await expect(page.getByText("Status: disabled", { exact: true })).toBeVisible();
    await memberPage.reload();
    await expect(
      memberPage.getByRole("heading", { name: "Page Not Found", exact: true }),
    ).toBeVisible();
    await page
      .getByRole("button", { name: "Revoke realm_observer Group Grant", exact: true })
      .click();
    await expect(page.getByText("No Group role grants.", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Remove Management Member", exact: true }).click();
    await expect(page.getByText("No members yet.", { exact: true })).toBeVisible();
    page.once("dialog", (dialog) => dialog.accept());
    await page.getByRole("button", { name: "Delete Management Group", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Management Groups", exact: true, level: 1 }),
    ).toBeVisible();
    await page.goto(memberUrl);
    page.once("dialog", (dialog) => dialog.accept());
    await page.getByRole("button", { name: "Remove From Tenant", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Management Users", exact: true, level: 1 }),
    ).toBeVisible();
    const invitedEmail = `pending-${randomUUID()}@example.test`;
    await page.getByRole("link", { name: "Invite Management User", exact: true }).click();
    await expect(page.getByLabel("Invitation Email", { exact: true })).toBeVisible();
    await page.reload();
    await page.getByLabel("Invitation Email", { exact: true }).fill(invitedEmail);
    await page.getByRole("button", { name: "Invite Management User", exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: "Invitation created." })).toBeVisible();
    await page.getByRole("link", { name: "View Management Users", exact: true }).click();
    const invitation = page
      .getByRole("heading", { name: invitedEmail, exact: true })
      .locator("xpath=ancestor::tr");
    await expect(invitation).toContainText("pending");
    await invitation.getByRole("button", { name: `Resend ${invitedEmail}`, exact: true }).click();
    await expect(page.getByText("Invitation updated.", { exact: true })).toBeVisible();
    page.once("dialog", (dialog) => dialog.accept());
    await invitation
      .getByRole("button", { name: `Revoke ${invitedEmail} Invitation`, exact: true })
      .click();
    await expect(invitation).toContainText("revoked");
    await memberPage.goto(owner.tenantUrl);
    await expect(
      memberPage.getByRole("heading", { name: "Page Not Found", exact: true }),
    ).toBeVisible();
    await memberPage.goto(member.tenantUrl);
    await expect(
      memberPage.getByRole("heading", { name: "Management Member Tenant", exact: true }),
    ).toBeVisible();
    await page.goto(roleUrl);
    page.once("dialog", (dialog) => dialog.accept());
    await page
      .getByRole("button", { name: "Delete Realm Observer Management Role", exact: true })
      .click();
    await expect(
      page.getByRole("alert").filter({ hasText: "the role is still mapped" }),
    ).toBeVisible();
    await page.goto(setUrl);
    page.once("dialog", (dialog) => dialog.accept());
    await page
      .getByRole("button", { name: "Delete Every Realm Preview Resource Set", exact: true })
      .click();
    await expect(
      page
        .getByRole("alert")
        .filter({ hasText: "the resource set is still used by a role mapping" }),
    ).toBeVisible();
    await page.goto(`${owner.tenantUrl}/roles/new`);
    await createRole.getByLabel("Management Role Code", { exact: true }).fill("unused_observer");
    await createRole.getByLabel("Management Role Name", { exact: true }).fill("Unused Observer");
    await createRole
      .getByLabel("Search Management Permissions", { exact: true })
      .fill("realm:read");
    await createRole.getByRole("checkbox", { name: /realm:read/ }).check();
    await createRole.getByRole("button", { name: "Create Management Role", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Unused Observer", exact: true })).toBeVisible();
    page.once("dialog", (dialog) => dialog.accept());
    await page
      .getByRole("button", { name: "Delete Unused Observer Management Role", exact: true })
      .click();
    await expect(page.getByRole("heading", { name: "Unused Observer", exact: true })).toHaveCount(
      0,
    );
    await page.goto(`${owner.tenantUrl}/resource-sets/new`);
    await createSet.getByRole("combobox", { name: "Resource Kind", exact: true }).click();
    await page.getByRole("option", { name: "Tenant", exact: true }).click();
    await createSet.getByRole("button", { name: "Add Coverage Selector", exact: true }).click();
    await createSet.getByLabel("Resource Set Name", { exact: true }).fill("Unused Coverage");
    await createSet.getByRole("button", { name: "Create Resource Set", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Unused Coverage", exact: true })).toBeVisible();
    page.once("dialog", (dialog) => dialog.accept());
    await page
      .getByRole("button", { name: "Delete Unused Coverage Resource Set", exact: true })
      .click();
    await expect(page.getByRole("heading", { name: "Unused Coverage", exact: true })).toHaveCount(
      0,
    );

    await page.getByRole("button", { name: "Account Menu", exact: true }).click();
    await page.getByRole("menuitem", { name: "Log Out", exact: true }).click();
    await page.getByRole("button", { name: "Log Out", exact: true }).click();
    await page.getByLabel("Email", { exact: true }).fill(member.email);
    await page.getByLabel("Password", { exact: true }).fill(member.password);
    await page.getByRole("button", { name: "Log In", exact: true }).click();
    await expect(page.locator("[data-console-footer]")).toContainText(member.email);
    const switchedHtml = await (await page.context().request.get("/console")).text();
    expect(switchedHtml).not.toContain(owner.email);
    expect(switchedHtml).not.toContain("Management Owner Tenant");
    expect(errors).toEqual([]);
  } finally {
    await memberContext.close();
  }
});
