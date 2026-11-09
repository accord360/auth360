import { afterEach, expect, it, vi } from "vitest";
import { connectionRoute } from "./connections.server";
import { seal, sessionName } from "./security/cookies.server";
function urlOf(input: Parameters<typeof fetch>[0]) {
  return typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
}
function bodyOf(body: RequestInit["body"]) {
  if (typeof body !== "string") throw new Error("Expected fixture JSON body");
  return JSON.parse(body) as Record<string, unknown>;
}
const directory = "816da5da-72b7-498c-abcd-f1785106934b";
const connector = "194a042c-178c-49ba-8d15-030b24f3c5de";
const connection = "31b5dfc8-74e8-40a2-9b66-0fd04fb0d4ce";
const transaction = "b891766c-adc1-43af-91a8-0cd6b3a2f998";
const interaction = "c7dbed32-a2b0-4e78-8b3b-fd5fc7de553c";
const config = {
  apiUrl: "http://api:3002",
  origin: "http://localhost:3112",
  local: true,
  keys: [Buffer.alloc(32, 1)],
};
const callback = `/v1/identity-directories/${directory}/connections/${connector}/callback`;
const cookies = [
  `${sessionName(directory)}=${seal(config, sessionName(directory), { token: "customer-session", csrf: "customer-csrf" }, 600)}`,
  `customer_ui_browser=${seal(config, "browser", "browser-proof", 600)}`,
  `customer_interaction_${directory}=${seal(config, `customer_interaction_${directory}`, { handle: `${interaction}.binding.csrf`, browser: "browser-proof" }, 600)}`,
].join("; ");
afterEach(() => vi.restoreAllMocks());
it("passes the explicitly selected reconnect and exact consent scopes, then returns to consent", async () => {
  const calls: { url: string; body?: Record<string, unknown> }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = urlOf(input);
    if (url.endsWith("/authentication")) return Response.json({ status: "ready" });
    calls.push({ url, body: init?.body ? bodyOf(init.body) : undefined });
    expect(new Headers(init?.headers).get("Authorization")).toBe("Bearer customer-session");
    if (url.includes("/interactions/"))
      return Response.json({
        delegation: {
          connector_id: connector,
          provider_scopes: ["openid", "https://www.googleapis.com/auth/gmail.readonly"],
        },
      });
    if (url.endsWith("/start"))
      return Response.json(
        {
          authorization_url: `https://accounts.google.com/o/oauth2/v2/auth?state=${transaction}.state`,
        },
        {
          headers: {
            "Set-Cookie": `customer_connection_${transaction}=provider-proof; Path=${callback}; HttpOnly; SameSite=Lax`,
          },
        },
      );
    return Response.json({ connection_id: connection });
  });
  const started = (await connectionRoute(
    new Request(
      config.origin + `/identity-directories/${directory}/connections/${connector}/start`,
      {
        method: "POST",
        headers: { cookie: cookies, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          _csrf: "customer-csrf",
          return_to_consent: "true",
          reconnect_id: connection,
        }),
      },
    ),
    config,
  ))!;
  expect(started.status).toBe(200);
  expect(await started.text()).toContain("https://accounts.google.com/o/oauth2/v2/auth?state=");
  expect(calls[1].body).toEqual({
    reconnect_id: connection,
    scopes: ["openid", "https://www.googleapis.com/auth/gmail.readonly"],
  });
  const nextCookies = started.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .join("; ");
  const returned = (await connectionRoute(
    new Request(config.origin + callback + `?state=${transaction}.state&code=one-use-code`, {
      headers: { cookie: cookies + "; " + nextCookies },
    }),
    config,
  ))!;
  expect(returned.headers.get("location")).toBe(`/identity-directories/${directory}/authorize`);
  expect(calls[2].url).toContain(callback);
  expect(returned.headers.get("set-cookie")).not.toContain(`${sessionName(directory)}=;`);
});

for (const result of [
  "cancelled",
  "changed",
  "unavailable",
  "standalone",
  "changed-interaction",
] as const) {
  it(`keeps the protected return destination for ${result}`, async () => {
    let callbackCalls = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = urlOf(input);
      if (url.endsWith("/authentication")) return Response.json({ status: "ready" });
      if (url.endsWith("/authentication")) return Response.json({ status: "ready" });
      if (url.includes("/interactions/"))
        return Response.json({
          delegation: { connector_id: connector, provider_scopes: ["openid"] },
        });
      if (url.endsWith("/start"))
        return Response.json(
          {
            authorization_url: `https://accounts.google.com/o/oauth2/v2/auth?state=${transaction}.state`,
          },
          {
            headers: {
              "Set-Cookie": `customer_connection_${transaction}=provider-proof; Path=${callback}; HttpOnly; SameSite=Lax`,
            },
          },
        );
      callbackCalls++;
      if (result === "changed") return Response.json({ error: "conflict" }, { status: 409 });
      if (result === "unavailable") return Response.json({ error: "unavailable" }, { status: 503 });
      return Response.json({ connection_id: result === "cancelled" ? null : connection });
    });
    const started = (await connectionRoute(
      new Request(
        config.origin + `/identity-directories/${directory}/connections/${connector}/start`,
        {
          method: "POST",
          headers: { cookie: cookies, "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            _csrf: "customer-csrf",
            reconnect_id: connection,
            ...(result !== "standalone" ? { return_to_consent: "true" } : {}),
          }),
        },
      ),
      config,
    ))!;
    const nextCookies = started.headers
      .getSetCookie()
      .map((value) => value.split(";")[0])
      .join("; ");
    const originalCookies =
      result === "changed-interaction"
        ? cookies.replace(
            /customer_interaction_[^;]+/,
            `customer_interaction_${directory}=different-proof`,
          )
        : cookies;
    const response = (await connectionRoute(
      new Request(config.origin + callback + `?state=${transaction}.state&code=code`, {
        headers: { cookie: originalCookies + "; " + nextCookies },
      }),
      config,
    ))!;
    const destination = response.headers.get("location")!;
    if (result === "standalone")
      expect(destination).toBe(
        `/identity-directories/${directory}/account/connections/${connection}`,
      );
    else if (result === "changed-interaction") {
      expect(callbackCalls).toBe(0);
      expect(destination).toBe(
        `/identity-directories/${directory}/account/connections?connection_error=invalid`,
      );
    } else
      expect(destination).toBe(
        `/identity-directories/${directory}/authorize?connection_error=${result}`,
      );
    expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
  });
}

it("routes stale account-origin Connect to fresh sign-in and returns to Connections without replaying it", async () => {
  const { nativeRoute } = await import("./hosted.server");
  const { unseal } = await import("./security/cookies.server");
  let starts = 0;
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const path = new URL(urlOf(input)).pathname;
    if (path.endsWith("/start")) {
      starts++;
      return Response.json({ error: "unauthenticated" }, { status: 401 });
    }
    return Response.json({});
  });
  const response = (await connectionRoute(
    new Request(
      config.origin + `/identity-directories/${directory}/connections/${connector}/start`,
      {
        method: "POST",
        headers: { cookie: cookies },
        body: new URLSearchParams({ _csrf: "customer-csrf" }),
      },
    ),
    config,
  ))!;
  expect(response.status).toBe(303);
  expect(response.headers.get("location")).toBe(`/identity-directories/${directory}/login`);
  const returned = response.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .join("; ");
  const returnName = `customer_return_${directory}`;
  const value = returned
    .split("; ")
    .find((c) => c.startsWith(returnName + "="))!
    .slice(returnName.length + 1);
  expect(unseal(config, returnName, value)).toEqual({
    path: `/identity-directories/${directory}/account/connections`,
    browser: "browser-proof",
  });
  vi.mocked(fetch).mockImplementation(async (input) => {
    const req = input as Request;
    if (req.method === "GET")
      return Response.json({ name: "Sales Genie", signup_policy: "closed", providers: [] });
    return Response.json({
      access_token: "fresh-customer-session",
      expires_at: new Date(Date.now() + 3600000).toISOString(),
    });
  });
  const headers = {
    cookie:
      cookies
        .split("; ")
        .filter((pair) => !pair.startsWith("customer_ui_browser="))
        .join("; ") +
      "; " +
      returned,
    Origin: config.origin,
  };
  const page = (await nativeRoute(
    new Request(config.origin + `/identity-directories/${directory}/login`, { headers }),
    config,
  ))!;
  expect(await page.text()).toContain("Sign in again to connect your service");
  const loggedIn = (await nativeRoute(
    new Request(config.origin + `/identity-directories/${directory}/login`, {
      method: "POST",
      headers,
      body: new URLSearchParams({
        _csrf: "browser-proof",
        identifier: "customer@example.test",
        password: "correct-password",
      }),
    }),
    config,
  ))!;
  expect(loggedIn.headers.get("location")).toBe(
    `/identity-directories/${directory}/account/connections`,
  );
  expect(loggedIn.headers.getSetCookie().join(";")).toContain(returnName + "=;");
  expect(starts).toBe(1);
});

it("does not replace the customer session bound to application consent on a 401", async () => {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    if (urlOf(input).endsWith("/authentication")) return Response.json({ status: "ready" });
    if (urlOf(input).includes("/interactions/"))
      return Response.json({
        delegation: { connector_id: connector, provider_scopes: ["openid"] },
      });
    return Response.json({ error: "unauthenticated" }, { status: 401 });
  });
  const response = await connectionRoute(
    new Request(
      config.origin + `/identity-directories/${directory}/connections/${connector}/start`,
      {
        method: "POST",
        headers: { cookie: cookies },
        body: new URLSearchParams({ _csrf: "customer-csrf", return_to_consent: "true" }),
      },
    ),
    config,
  );
  expect(response?.headers.get("location")).toBe(`/identity-directories/${directory}/authorize`);
  expect(response?.headers.get("set-cookie")).toBeNull();
});

for (const outcome of [
  "success",
  "cancelled",
  "changed-generation",
  "wrong-account",
  "partial-scopes",
  "changed-session",
] as const) {
  it(`uses one account reconnect start and callback without a scope/email queue: ${outcome}`, async () => {
    const starts: Record<string, unknown>[] = [];
    let callbacks = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = urlOf(input);
      if (url.endsWith("/start")) {
        starts.push(bodyOf(init?.body));
        return Response.json(
          {
            authorization_url: `https://accounts.google.com/o/oauth2/v2/auth?state=${transaction}.state`,
          },
          {
            headers: {
              "Set-Cookie": `customer_connection_${transaction}=provider-proof; Path=${callback}; HttpOnly; SameSite=Lax`,
            },
          },
        );
      }
      if (url.includes("/callback?")) {
        callbacks++;
        if (["changed-generation", "wrong-account", "partial-scopes"].includes(outcome))
          return Response.json({ error: "conflict" }, { status: 409 });
        return Response.json({ connection_id: outcome === "cancelled" ? null : connection });
      }
      throw new Error("Unexpected request: reconnect must not enumerate or queue grants in the UI");
    });
    const started = (await connectionRoute(
      new Request(
        config.origin + `/identity-directories/${directory}/connections/${connector}/start`,
        {
          method: "POST",
          headers: { cookie: cookies },
          body: new URLSearchParams({ _csrf: "customer-csrf", reconnect_account_id: connection }),
        },
      ),
      config,
    ))!;
    expect(started.status).toBe(200);
    expect(starts).toEqual([{ reconnect_id: connection, reconnect_account: true }]);
    const continuationCookies = started.headers
      .getSetCookie()
      .map((c) => c.split(";")[0])
      .join("; ");
    const currentCookies =
      outcome === "changed-session"
        ? cookies.replace(/customer_ui_session_[^;]+/, "unused=unused")
        : cookies;
    const changed =
      outcome === "changed-session"
        ? `${sessionName(directory)}=${seal(config, sessionName(directory), { token: "changed", csrf: "changed" }, 600)}; customer_ui_browser=${seal(config, "browser", "browser-proof", 600)}`
        : currentCookies;
    const returned = (await connectionRoute(
      new Request(config.origin + callback + `?state=${transaction}.state&code=one-use-code`, {
        headers: { cookie: changed + "; " + continuationCookies },
      }),
      config,
    ))!;
    expect(starts).toHaveLength(1);
    expect(callbacks).toBe(outcome === "changed-session" ? 0 : 1);
    expect(returned.headers.get("location")).toBe(
      `/identity-directories/${directory}/account/connections${outcome === "success" ? "" : `?connection_error=${outcome === "cancelled" ? "cancelled" : outcome === "changed-session" ? "invalid" : "changed"}`}`,
    );
    expect(returned.headers.getSetCookie().join(";")).toContain("Max-Age=0");
  });
}

it("rejects retired reconnect queue continuations without starting another provider request", async () => {
  const fetch = vi.spyOn(globalThis, "fetch");
  await expect(
    connectionRoute(
      new Request(
        config.origin + `/identity-directories/${directory}/connections/${connector}/start`,
        {
          method: "POST",
          headers: { cookie: cookies },
          body: new URLSearchParams({
            _csrf: "customer-csrf",
            reconnect_continue: "retired-queue",
          }),
        },
      ),
      config,
    ),
  ).rejects.toMatchObject({ status: 400 });
  expect(fetch).not.toHaveBeenCalled();
});
