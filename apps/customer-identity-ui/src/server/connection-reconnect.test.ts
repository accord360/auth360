import { afterEach, expect, it, vi } from "vitest";
import { connectionRoute } from "./connections.server";
import { seal, sessionName } from "./security/cookies.server";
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
    const url = String(input);
    calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : undefined });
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
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = String(input);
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
