#!/usr/bin/env node

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";

const baseUrl = process.env.AUTH360_E2E_BASE_URL ?? "http://localhost:3000";
const cdpUrl = process.env.AUTH360_E2E_CDP_URL ?? "http://127.0.0.1:9223";
const realmId = required("E2E_REALM_ID");
const foreignRealmId = required("E2E_OTHER_REALM_ID");
const operatorPassword = required("E2E_OPERATOR_PASSWORD");
const operatorLogin = process.env.E2E_OPERATOR_LOGIN ?? "principal.e2e";
const userMarker = crypto.randomUUID().slice(0, 8);
const originalName = `Principal E2E ${userMarker}`;
const updatedName = `${originalName} Updated`;
const primaryEmail = `principal-${userMarker}@example.test`;
const secondaryEmail = `principal-${userMarker}+secondary@example.test`;
const initialPassword = `Initial-${crypto.randomUUID()}-Aa1!`;
const replacementPassword = `Replacement-${crypto.randomUUID()}-Aa1!`;
const securityPassword = `Security-${crypto.randomUUID()}-Aa1!`;
const sentinels = [initialPassword, replacementPassword, securityPassword];

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

class CdpClient {
  constructor(socket) {
    this.socket = socket;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if (message.id) {
        const pending = this.pending.get(message.id);
        if (!pending) return;
        this.pending.delete(message.id);
        if (message.error) pending.reject(new Error(message.error.message));
        else pending.resolve(message.result ?? {});
        return;
      }
      for (const listener of this.listeners.get(message.method) ?? []) {
        listener(message.params ?? {});
      }
    });
  }

  static async connect(webSocketDebuggerUrl) {
    const socket = new WebSocket(webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", reject, { once: true });
    });
    return new CdpClient(socket);
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  on(method, listener) {
    const listeners = this.listeners.get(method) ?? [];
    listeners.push(listener);
    this.listeners.set(method, listeners);
  }

  close() {
    this.socket.close();
  }
}

async function newPage(url) {
  const response = await fetch(`${cdpUrl}/json/new?${encodeURIComponent(url)}`, {
    method: "PUT",
  });
  assert.equal(response.ok, true, `could not create Chrome target: ${response.status}`);
  const target = await response.json();
  return CdpClient.connect(target.webSocketDebuggerUrl);
}

const page = await newPage("about:blank");
const responseIds = [];
const browserLogs = [];
const managementRequests = [];

page.on("Network.responseReceived", ({ response, requestId }) => {
  if (response.url.startsWith(baseUrl)) responseIds.push({ requestId, url: response.url });
});
page.on("Network.requestWillBeSent", ({ request }) => {
  if (request.url.includes("/api/management/")) {
    managementRequests.push({
      url: request.url,
      method: request.method,
      headers: request.headers,
      postData: request.postData,
    });
  }
});
page.on("Log.entryAdded", ({ entry }) => browserLogs.push(entry.text ?? ""));
page.on("Runtime.consoleAPICalled", ({ args }) => {
  browserLogs.push(args.map((arg) => arg.value ?? arg.description ?? "").join(" "));
});

await page.send("Page.enable");
await page.send("Runtime.enable");
await page.send("Network.enable");
await page.send("Log.enable");

async function evaluate(expression) {
  const result = await page.send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (result.exceptionDetails) {
    throw new Error(result.exceptionDetails.exception?.description ?? "browser evaluation failed");
  }
  return result.result?.value;
}

async function eventually(description, operation, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const value = await operation();
      if (value) return value;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  const text = await evaluate("document.body?.innerText ?? ''").catch(() => "");
  throw new Error(`${description} timed out${lastError ? `: ${lastError.message}` : ""}\n${text}`);
}

async function navigate(url) {
  await page.send("Page.navigate", { url });
  await eventually(`navigation to ${url}`, async () => {
    const state = await evaluate("document.readyState");
    return state === "interactive" || state === "complete";
  });
}

async function bodyText() {
  return evaluate("document.body?.innerText ?? ''");
}

async function waitForText(text) {
  return eventually(`text ${JSON.stringify(text)}`, async () => (await bodyText()).includes(text));
}

async function setInputByLabel(label, value) {
  const changed = await evaluate(`(() => {
    const label = [...document.querySelectorAll('label')]
      .find((node) => node.textContent.includes(${JSON.stringify(label)}));
    const input = label?.querySelector('input');
    if (!input) return false;
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  })()`);
  assert.equal(changed, true, `input labelled ${label} was not found`);
}

async function setInputByPlaceholder(placeholder, value) {
  const changed = await evaluate(`(() => {
    const input = document.querySelector('input[placeholder=${JSON.stringify(placeholder)}]');
    if (!input) return false;
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  })()`);
  assert.equal(changed, true, `input with placeholder ${placeholder} was not found`);
}

async function submitFormWithText(text) {
  const submitted = await evaluate(`(() => {
    const form = [...document.querySelectorAll('form')]
      .find((node) => node.textContent.includes(${JSON.stringify(text)}));
    if (!form) return false;
    form.requestSubmit();
    return true;
  })()`);
  assert.equal(submitted, true, `form containing ${text} was not found`);
}

async function clickButton(text, rowText = null) {
  await eventually(`button ${JSON.stringify(text)}`, () => evaluate(`(() => {
      const scope = ${rowText === null ? "document" : `[...document.querySelectorAll('tr')].find((row) => row.textContent.includes(${JSON.stringify(rowText)}))`};
      const button = [...(scope?.querySelectorAll('button') ?? [])]
        .find((node) => node.textContent.trim() === ${JSON.stringify(text)});
      if (!button) return false;
      button.click();
      return true;
    })()`));
}

async function login(returnTo) {
  await page.send("Network.clearBrowserCookies");
  await navigate(`${baseUrl}/auth/start?return_to=${encodeURIComponent(returnTo)}`);
  await eventually("operator login form", () => evaluate("Boolean(document.querySelector('input[name=login_name]'))"));
  await evaluate(`(() => {
    const login = document.querySelector('input[name=login_name]');
    const password = document.querySelector('input[name=password]');
    login.value = ${JSON.stringify(operatorLogin)};
    password.value = ${JSON.stringify(operatorPassword)};
    login.form.requestSubmit();
  })()`);
  await eventually("authenticated console", async () => {
    const location = await evaluate("location.pathname");
    return location === returnTo;
  }, 30_000);
  await waitForText("Auth360");
}

function switchRole(roleId) {
  const escapedRealm = realmId.replaceAll("'", "''");
  const escapedRole = roleId.replaceAll("'", "''");
  const sql = [
    "begin",
    `update operator_role_assignments set role_id='${escapedRole}', realm_id='${escapedRealm}' where revoked_at is null`,
    "update authorization_state set revision=revision+1, updated_at=now() where singleton=true",
    "commit",
  ].join("; ");
  execFileSync("docker", [
    "compose", "exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "auth360",
    "-v", "ON_ERROR_STOP=1", "-c", sql,
  ], { stdio: "ignore" });
}

function assertSecretAbsent(haystack, surface) {
  for (const sentinel of sentinels) {
    assert.equal(haystack.includes(sentinel), false, `${surface} leaked a sentinel password`);
  }
}

try {
  switchRole("rol_realm_administrator");
  await login(`/realms/${realmId}/users`);
  await waitForText("Users");
  await clickButton("Create User");
  await waitForText(`Create User in ${realmId}`);
  await setInputByLabel("Display name", originalName);
  await setInputByLabel("Primary email", primaryEmail);
  await setInputByLabel("Optional initial password", initialPassword);
  await submitFormWithText("Primary email");
  await eventually("created User detail", async () => {
    const path = await evaluate("location.pathname");
    return path.startsWith(`/realms/${realmId}/users/usr_`) && (await bodyText()).includes(originalName);
  }, 30_000);
  const userId = (await evaluate("location.pathname")).split("/").at(-1);
  assert.match(userId, /^usr_[0-9a-f]{32}$/);
  for (const section of ["Overview", "Identifiers", "Credentials", "Activity", "Safe Raw / JSON"]) {
    await waitForText(section);
  }

  await setInputByLabel("Display name", updatedName);
  await submitFormWithText("Save profile");
  await waitForText(updatedName);

  await setInputByPlaceholder("Add secondary email", secondaryEmail);
  await submitFormWithText("Add identifier");
  await waitForText(secondaryEmail);
  await clickButton("Make primary", secondaryEmail);
  await eventually("secondary identifier promotion", async () => evaluate(`(() => {
    const row = [...document.querySelectorAll('tr')].find((node) => node.textContent.includes(${JSON.stringify(secondaryEmail)}));
    return row?.textContent.includes('Primary') ?? false;
  })()`));

  await setInputByLabel("Set or replace password", replacementPassword);
  await setInputByLabel("Confirm password", replacementPassword);
  await submitFormWithText("Set or replace password");
  await eventually("cleared password fields", () => evaluate(`(() =>
    [...document.querySelectorAll('input[type=password]')].every((input) => input.value === '')
  )()`));
  await eventually("completed password replacement", async () => {
    const text = await bodyText();
    return text.includes("Revoked") && text.includes("Active");
  });

  await clickButton("Disable");
  await waitForText("Disable User?");
  const confirmation = await bodyText();
  assert.match(confirmation, /no general application (?:login or )?Sessions (?:currently )?exist to revoke/i);
  await clickButton("Disable User");
  await eventually("disabled User", async () => (await bodyText()).includes("Re-enable"));
  await clickButton("Re-enable");
  await eventually("re-enabled User", async () => (await bodyText()).includes("Disable"));
  await page.send("Page.reload");
  await waitForText(updatedName);
  await waitForText("Activity");
  const activity = await bodyText();
  for (const event of ["user.created", "user.updated", "user.identifier.added", "user.identifier.primary_changed", "user.password.replaced", "user.disabled", "user.enabled"]) {
    assert.equal(activity.includes(event), true, `activity did not include ${event}`);
  }
  assert.equal(activity.includes("Open full audit log"), true);

  const profileMutation = [...managementRequests].reverse().find((request) =>
    request.method === "POST" && request.url.endsWith(`/users/${userId}`),
  );
  assert.ok(profileMutation?.postData, "profile mutation request was not captured");

  await navigate(`${baseUrl}/realms/${foreignRealmId}/users/${userId}`);
  await eventually("cross-Realm denial", async () => {
    const text = await bodyText();
    return text.includes("not permitted") || text.includes("Request failed") || text.includes("Not Found");
  });
  assert.equal((await bodyText()).includes(updatedName), false, "foreign route rendered cached User data");

  switchRole("rol_auditor");
  await login(`/realms/${realmId}/users/${userId}`);
  await waitForText(updatedName);
  assert.equal(await evaluate(`Boolean([...document.querySelectorAll('button')].find((node) => ['Disable','Re-enable','Save profile','Set password','Add identifier'].includes(node.textContent.trim())))`), false, "Auditor received mutation controls");
  const auditorCrafted = await evaluate(`fetch(${JSON.stringify(profileMutation.url)}, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: ${JSON.stringify(profileMutation.postData)},
  }).then(async (response) => ({ status: response.status, body: await response.text() }))`);
  assert.equal(auditorCrafted.status >= 400, true, "crafted Auditor mutation was not denied");
  assert.match(auditorCrafted.body, /403|forbidden|not permitted/i);
  assertSecretAbsent(auditorCrafted.body, "Auditor denial response");

  switchRole("rol_security_administrator");
  await login(`/realms/${realmId}/users/${userId}`);
  await waitForText("Credentials");
  assert.equal((await bodyText()).includes("Save profile"), false, "Security Administrator received profile management");
  assert.equal((await bodyText()).includes("Add identifier"), false, "Security Administrator received identifier management");
  assert.equal((await bodyText()).includes("Set password"), true, "Security Administrator lacked credential management");
  const securityCrafted = await evaluate(`fetch(${JSON.stringify(profileMutation.url)}, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: ${JSON.stringify(profileMutation.postData)},
  }).then(async (response) => ({ status: response.status, body: await response.text() }))`);
  assert.equal(securityCrafted.status >= 400, true, "crafted Security Administrator profile mutation was not denied");
  assert.match(securityCrafted.body, /403|forbidden|not permitted/i);
  await setInputByLabel("Set or replace password", securityPassword);
  await setInputByLabel("Confirm password", securityPassword);
  await submitFormWithText("Set or replace password");
  await eventually("Security Administrator password mutation", async () => {
    const values = await evaluate("[...document.querySelectorAll('input[type=password]')].map((input) => input.value)");
    return values.length === 2 && values.every((value) => value === "");
  });

  await new Promise((resolve) => setTimeout(resolve, 500));
  const responseBodies = [];
  for (const { requestId } of responseIds) {
    try {
      const response = await page.send("Network.getResponseBody", { requestId });
      responseBodies.push(response.body ?? "");
    } catch {
      // Redirects, cached assets, and already-evicted bodies are not readable.
    }
  }
  const rendered = await evaluate("document.documentElement.outerHTML");
  const storage = await evaluate(`JSON.stringify({
    local: Object.fromEntries(Object.entries(localStorage)),
    session: Object.fromEntries(Object.entries(sessionStorage)),
    url: location.href,
    resources: performance.getEntriesByType('resource').map((entry) => entry.name),
  })`);
  const cookies = JSON.stringify((await page.send("Network.getAllCookies")).cookies ?? []);
  assertSecretAbsent(rendered, "rendered HTML and hydration DOM");
  assertSecretAbsent(storage, "browser storage and URLs");
  assertSecretAbsent(cookies, "browser cookies");
  assertSecretAbsent(browserLogs.join("\n"), "browser logs");
  assertSecretAbsent(responseBodies.join("\n"), "network responses");

  process.stdout.write(JSON.stringify({
    ok: true,
    userId,
    primaryRealmId: realmId,
    foreignRealmId,
    checks: [
      "realm_administrator_user_journey",
      "auditor_read_only_and_crafted_denial",
      "security_administrator_credential_only",
      "cross_realm_non_disclosure",
      "browser_secret_surfaces",
    ],
  }, null, 2));
  process.stdout.write("\n");
} finally {
  try {
    switchRole("rol_realm_administrator");
  } finally {
    page.close();
  }
}
