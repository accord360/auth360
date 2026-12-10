import { afterEach, expect, it, vi } from "vitest";
import { nativeRoute } from "./hosted.server";
import { seal, sessionName } from "./security/cookies.server";

const directory = "816da5da-72b7-498c-abcd-f1785106934b";
const interaction = "c7dbed32-a2b0-4e78-8b3b-fd5fc7de553c";
const config = {
  apiUrl: "http://api:3002",
  origin: "http://localhost:3112",
  local: true,
  keys: [Buffer.alloc(32, 1)],
};
const path = `/identity-directories/${directory}/authorize`;
const browser = "browser-proof-canary";
const view = {
  client_name: "Sales Genie",
  redirect_uri: "https://rp.example/callback",
  scopes: ["openid"],
  organization_id: null,
  delegation: null,
  authenticated: false,
};
function request(body?: Record<string, string>, customer = true) {
  const cookies = [
    `customer_ui_browser=${seal(config, "browser", browser, 600)}`,
    `customer_interaction_${directory}=${seal(config, `customer_interaction_${directory}`, { handle: `${interaction}.binding.csrf`, browser }, 600)}`,
    "customer_ui_admin=administrator-session-canary",
    ...(customer
      ? [
          `${sessionName(directory)}=${seal(config, sessionName(directory), { token: "customer-session-canary", csrf: "session-csrf-canary" }, 600)}`,
        ]
      : []),
  ];
  return new Request(config.origin + path, {
    method: body ? "POST" : "GET",
    headers: {
      cookie: cookies.join("; "),
      ...(body ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
    },
    ...(body ? { body: new URLSearchParams(body) } : {}),
  });
}
afterEach(() => vi.restoreAllMocks());

it("shows the customer profile obtained with the directory session, never administrator identity", async () => {
  const transport = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const req = input as Request;
    if (new URL(req.url).pathname.endsWith("/authentication"))
      return Response.json({ status: "ready" });
    expect(req.headers.get("Authorization")).toBe("Bearer customer-session-canary");
    const data = new URL(req.url).pathname.endsWith("/me")
      ? {
          id: directory,
          display_name: "Customer name",
          identifier: "customer@example.test",
          revision: 1,
        }
      : view;
    return Response.json(data);
  });
  const response = (await nativeRoute(request(), config))!;
  const html = await response.text();
  expect(html).toContain("Customer approving this request");
  expect(html).toContain("Customer name");
  expect(html).toContain("customer@example.test");
  expect(html).toContain("Use a different account");
  expect(html).not.toContain("customer-session-canary");
  expect(html).not.toContain("administrator-session-canary");
  expect(html).not.toMatch(/<script[^>]*src=/);
  expect(html).toContain('data-locale-auto-submit=""');
  expect(transport).toHaveBeenCalledTimes(2);
});

it("does not accept an administrator cookie as customer sign-in", async () => {
  const transport = vi.spyOn(globalThis, "fetch");
  const response = (await nativeRoute(request(undefined, false), config))!;
  expect(response.headers.get("location")).toBe(`/identity-directories/${directory}/login`);
  expect(transport).not.toHaveBeenCalled();
});

it("switches an unbound login while retaining its original interaction and administrator cookie", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(Response.json(view));
  const response = (await nativeRoute(
    request({ _csrf: browser, _action: "switch_account" }),
    config,
  ))!;
  expect(response.headers.get("location")).toBe(`/identity-directories/${directory}/login`);
  const cookie = response.headers.get("set-cookie")!;
  expect(cookie).toContain(`${sessionName(directory)}=;`);
  expect(cookie).not.toContain(`customer_interaction_${directory}=`);
  expect(cookie).not.toContain("customer_ui_admin=");
});

it("cancels a bound request before switching instead of rebinding another customer", async () => {
  const calls: Request[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const req = input as Request;
    if (new URL(req.url).pathname.endsWith("/authentication"))
      return Response.json({ status: "ready" });
    calls.push(req);
    return Response.json(
      req.method === "GET"
        ? { ...view, authenticated: true }
        : { redirect_uri: "https://rp.example/callback?error=access_denied" },
    );
  });
  const response = (await nativeRoute(
    request({ _csrf: browser, _action: "switch_account" }),
    config,
  ))!;
  expect(await response.text()).toContain(
    "This consent request has been canceled. No access was granted.",
  );
  expect(calls.map((req) => new URL(req.url).pathname.split("/").at(-1))).toEqual([
    interaction,
    "authenticate",
    "consent",
  ]);
  expect(await calls[2].json()).toEqual({ approve: false });
  const cookie = response.headers.get("set-cookie")!;
  expect(cookie).toContain(`${sessionName(directory)}=;`);
  expect(cookie).toContain(`customer_interaction_${directory}=;`);
  expect(cookie).not.toContain("customer_ui_admin=");
});

it("rejects account switching without the original browser CSRF proof", async () => {
  const transport = vi.spyOn(globalThis, "fetch");
  await expect(
    nativeRoute(request({ _csrf: "wrong", _action: "switch_account" }), config),
  ).rejects.toMatchObject({ status: 403 });
  expect(transport).not.toHaveBeenCalled();
});

it("offers an explicit reconnect for an existing consent account and preserves the consent return", async () => {
  const connection = "31b5dfc8-74e8-40a2-9b66-0fd04fb0d4ce";
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const req = input as Request;
    if (new URL(req.url).pathname.endsWith("/authentication"))
      return Response.json({ status: "ready" });
    if (new URL(req.url).pathname.endsWith("/me"))
      return Response.json({ display_name: "Customer", identifier: "customer@example.test" });
    return Response.json({
      ...view,
      authenticated: true,
      delegation: {
        is_agent: true,
        authorization_duration_seconds: 600,
        retains_connection: true,
        name: "Sales Genie",
        service: "Gmail",
        connector_id: directory,
        provider_scopes: ["openid", "https://www.googleapis.com/auth/gmail.readonly"],
        connections: [{ id: connection, subject: "provider-account", generation: 2 }],
      },
    });
  });
  const html = await (await nativeRoute(request(), config))!.text();
  expect(html).toContain('name="reconnect_id" value="' + connection + '"');
  expect(html).toContain('name="return_to_consent" value="true"');
  expect(html).toContain("Reconnect Gmail");
  expect(html).toContain("Connect a different account");
  expect(html).not.toContain("customer-session-canary");
});

it("offers the owned reconnect-required account without making it eligible for app approval", async () => {
  const connection = "31b5dfc8-74e8-40a2-9b66-0fd04fb0d4ce";
  const delegated = {
    ...view,
    authenticated: true,
    delegation: {
      is_agent: true,
      authorization_duration_seconds: 600,
      retains_connection: true,
      name: "Sales Genie",
      service: "Gmail",
      connector_id: directory,
      provider_scopes: ["openid", "https://www.googleapis.com/auth/gmail.readonly"],
      connections: [],
    },
  };
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const req = input as Request;
    if (new URL(req.url).pathname.endsWith("/authentication"))
      return Response.json({ status: "ready" });
    expect(req.headers.get("Authorization")).toBe("Bearer customer-session-canary");
    const url = new URL(req.url);
    if (url.pathname.endsWith("/me"))
      return Response.json({ display_name: "Customer", identifier: "customer@example.test" });
    if (url.pathname.endsWith("/connections"))
      return Response.json({
        items: [
          {
            id: connection,
            connector_id: directory,
            account_subject: "owned-account",
            generation: 1,
            status: "reconnect_required",
            scopes: delegated.delegation.provider_scopes,
          },
        ],
        next_cursor: null,
      });
    return Response.json(delegated);
  });
  const original = request();
  const response = (await nativeRoute(
    new Request(original.url + "?connection_error=changed", { headers: original.headers }),
    config,
  ))!;
  const html = await response.text();
  expect(html).toContain('name="reconnect_id" value="' + connection + '"');
  expect(html).toContain("Reconnect Gmail");
  expect(html).toContain("The connection changed. Reconnect the existing account below");
  expect(html).toMatch(
    /<button(?=[^>]*disabled="")(?=[^>]*name="approve")(?=[^>]*value="true")[^>]*>/,
  );
  expect(html).not.toContain('value="' + connection + ':1"');
});

it("starts new permission consent instead of reconnecting a freebusy-only Calendar account", async () => {
  const connection = "31b5dfc8-74e8-40a2-9b66-0fd04fb0d4ce";
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const req = input as Request;
    if (new URL(req.url).pathname.endsWith("/authentication"))
      return Response.json({ status: "ready" });
    const path = new URL(req.url).pathname;
    if (path.endsWith("/me"))
      return Response.json({ display_name: "Customer", identifier: "customer@example.test" });
    if (path.endsWith("/connections"))
      return Response.json({
        items: [
          {
            id: connection,
            connector_id: directory,
            account_subject: "same-google-account",
            generation: 1,
            status: "ready",
            scopes: ["openid", "https://www.googleapis.com/auth/calendar.freebusy"],
          },
        ],
        next_cursor: null,
      });
    return Response.json({
      ...view,
      authenticated: true,
      delegation: {
        is_agent: true,
        authorization_duration_seconds: 600,
        retains_connection: true,
        name: "Sales Genie",
        service: "Calendar",
        connector_id: directory,
        provider_scopes: ["openid", "https://www.googleapis.com/auth/calendar.readonly"],
        connections: [],
      },
    });
  });
  const html = await (await nativeRoute(request(), config))!.text();
  expect(html).toContain("Connect with requested permissions");
  expect(html).toContain("same account");
  expect(html).not.toContain('name="reconnect_id"');
  expect(html).toContain('name="return_to_consent" value="true"');
  expect(html).not.toContain("Reconnect Calendar");
});

function delegationFixture(duration = 600) {
  return {
    ...view,
    authenticated: false,
    delegation: {
      is_agent: true,
      authorization_duration_seconds: duration,
      retains_connection: true,
      name: "Sales Genie",
      service: "Calendar",
      connector_id: directory,
      provider_scopes: ["openid", "https://www.googleapis.com/auth/calendar.readonly"],
      connections: [
        {
          id: directory,
          generation: 1,
          subject: "opaque-provider-subject",
          account_email: "calendar@example.test",
        },
      ],
    },
  };
}

it.each([
  [600, "10 minutes"],
  [36000, "10 hours"],
  [61, "61 seconds"],
])(
  "renders registered duration %i consistently with visible custody disclosure",
  async (duration, label) => {
    const calls: Request[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const req = input as Request;
      calls.push(req);
      const path = new URL(req.url).pathname;
      if (path.endsWith("/authentication"))
        return Response.json({ status: "ready", redirect_uri: null });
      if (path.endsWith("/authenticate")) return Response.json({ status: "completed" });
      if (path.endsWith("/me"))
        return Response.json({ display_name: "Customer", identifier: "customer@example.test" });
      if (path.endsWith("/connections")) return Response.json({ items: [], next_cursor: null });
      return Response.json(delegationFixture(Number(duration)));
    });
    const html = await (await nativeRoute(request(), config))!.text();
    expect(html).toContain(`Allow for ${label}`);
    expect(html).toContain("Your connection stays saved.");
    expect(html).toContain("until you disconnect or the service ends the connection");
    expect(html).toContain("calendar@example.test");
    expect(html).toContain("Read your calendars and events");
    expect(html).toContain('form="agent-consent-decision"');
    expect(html).not.toContain('name="duration_seconds"');
    expect(html).not.toMatch(/<script[^>]*src=/);
    expect(html).toContain('data-locale-auto-submit=""');
    expect(html).not.toContain("customer-session-canary");
    const eligibility = calls.findIndex((r) => r.url.endsWith("/authentication"));
    const binding = calls.findIndex((r) => r.url.endsWith("/authenticate"));
    expect(eligibility).toBeGreaterThanOrEqual(0);
    expect(binding).toBeGreaterThan(eligibility);
  },
);

it("requires fresh authentication before binding and preserves the unbound interaction", async () => {
  const calls: Request[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const req = input as Request;
    calls.push(req);
    return Response.json(
      req.url.endsWith("/authentication")
        ? { status: "reauthentication_required", redirect_uri: null }
        : delegationFixture(),
    );
  });
  const response = (await nativeRoute(request(), config))!;
  expect(response.headers.get("location")).toBe(`/identity-directories/${directory}/login`);
  expect(response.headers.get("set-cookie")).toContain(`${sessionName(directory)}=;`);
  expect(response.headers.get("set-cookie")).not.toContain(`customer_interaction_${directory}=`);
  expect(calls.some((r) => r.url.endsWith("/authenticate"))).toBe(false);
});

it("returns a terminated stale bound attempt through the API-supplied application callback", async () => {
  const destination = "https://rp.example/callback?error=login_required&state=original";
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
    Response.json(
      (input as Request).url.endsWith("/authentication")
        ? { status: "restart_required", redirect_uri: destination }
        : delegationFixture(),
    ),
  );
  const response = (await nativeRoute(request(), config))!;
  expect(response.status).toBe(200);
  expect(await response.text()).toContain(
    "https://rp.example/callback?error=login_required&amp;state=original",
  );
  expect(response.headers.get("set-cookie")).toContain(`customer_interaction_${directory}=;`);
});

it("reports an eligibility outage without treating it as a reason to clear customer sign-in", async () => {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) =>
    (input as Request).url.endsWith("/authentication")
      ? Response.json({ error: "temporarily_unavailable" }, { status: 503 })
      : Response.json(delegationFixture()),
  );
  await expect(nativeRoute(request(), config)).rejects.toMatchObject({ status: 503 });
});

it.each(["NaN", "Infinity", "1e9", "-1", "0", "86401"])(
  "rejects malformed native duration %s before contacting the API",
  async (duration) => {
    const transport = vi.spyOn(globalThis, "fetch");
    await expect(
      nativeRoute(request({ _csrf: browser, approve: "true", duration_seconds: duration }), config),
    ).rejects.toMatchObject({ status: 400 });
    expect(transport).not.toHaveBeenCalled();
  },
);

it("disables an unsupported registered period without clearing customer sign-in", async () => {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const path = new URL((input as Request).url).pathname;
    if (path.endsWith("/authentication"))
      return Response.json({ status: "duration_unavailable", redirect_uri: null });
    if (path.endsWith("/authenticate")) return Response.json({ status: "completed" });
    if (path.endsWith("/me"))
      return Response.json({ display_name: "Customer", identifier: "customer@example.test" });
    if (path.endsWith("/connections")) return Response.json({ items: [], next_cursor: null });
    return Response.json(delegationFixture(36000));
  });
  const response = (await nativeRoute(request(), config))!;
  const html = await response.text();
  expect(html).toContain("requests more time than your sign-in session permits");
  expect(html).toContain("Allow for 10 hours");
  expect(html).toMatch(
    /<button(?=[^>]*disabled="")(?=[^>]*name="approve")(?=[^>]*value="true")[^>]*>/,
  );
  expect(response.headers.get("set-cookie")).toBeNull();
});
