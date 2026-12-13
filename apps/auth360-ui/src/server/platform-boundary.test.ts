import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { secureRequest, appearance, api, landingSession } from "./platform.server";
vi.mock("../styles/app.css?url", () => ({ default: "/assets/platform.css" }));
beforeEach(() => {
  vi.stubEnv("AUTH360_PLATFORM_UI_ENVIRONMENT", "local");
  vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", "http://localhost:3000");
  vi.stubEnv("AUTH360_PLATFORM_API_URL", "http://localhost:3001");
  vi.stubEnv("AUTH360_PLATFORM_BFF_KEYS", "fixture-bff-key-canary-".repeat(3));
  vi.stubEnv("AUTH360_PLATFORM_BFF_KEYS_FILE", "");
  vi.stubEnv("AUTH360_PLATFORM_UI_TRUST_PROXY", "");
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});
describe("platform BFF boundary", () => {
  it("returns signed-out landing state without a session or after revocation", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 401 }));
    vi.stubGlobal("fetch", fetch);
    expect(await landingSession(new Request("http://localhost:3000/"))).toEqual({
      signedIn: false,
    });
    expect(fetch).not.toHaveBeenCalled();
    expect(
      await landingSession(
        new Request("http://localhost:3000/", {
          headers: { cookie: "auth360_platform_session=expired" },
        }),
      ),
    ).toEqual({ signedIn: false });
  });
  it("serves the configured loopback landing when the API is offline and rejects host aliases", async () => {
    const origin = "http://127.0.0.1:3000";
    vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", origin);
    const fetch = vi.fn().mockRejectedValue(new Error("offline"));
    vi.stubGlobal("fetch", fetch);
    const render = vi.fn(async () => {
      const state = await landingSession(
        new Request(origin, { headers: { cookie: "auth360_platform_session=expired" } }),
      );
      return Response.json(state);
    });
    expect((await secureRequest(new Request("http://localhost:3000/"), render)).status).toBe(400);
    expect(render).not.toHaveBeenCalled();
    const page = await secureRequest(new Request(origin), render);
    expect(page.status).toBe(200);
    expect(await page.json()).toEqual({ signedIn: false });
    expect(fetch).toHaveBeenCalledOnce();
  });

  it("projects only validated session status onto the public landing", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(Response.json({ workspaces: [{ name: "Private workspace" }] })),
    );
    expect(
      await landingSession(
        new Request("http://localhost:3000/", {
          headers: { cookie: "auth360_platform_session=valid" },
        }),
      ),
    ).toEqual({ signedIn: true });
  });

  it("keeps delayed workspace reads bound to their original request", async () => {
    let finishOld!: (value: Response) => void;
    const oldResponse = new Promise<Response>((resolve) => {
      finishOld = resolve;
    });
    const calls: Array<{ url: string; session: string | null }> = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((url: string, init: RequestInit) => {
        calls.push({ url, session: new Headers(init.headers).get("x-auth360-session") });
        return url.endsWith("/old/reports")
          ? oldResponse
          : Promise.resolve(Response.json({ workspace: "new", items: [] }));
      }),
    );
    const request = (session: string) =>
      new Request("http://localhost:3000/workspaces", {
        headers: { cookie: `auth360_platform_session=${session}` },
      });
    const old = api(request("old-session"), "/v1/workspaces/old/reports");
    const current = await api(request("new-session"), "/v1/workspaces/new/reports");
    expect(current.value.workspace).toBe("new");
    finishOld(Response.json({ workspace: "old", items: [{ action: "old-only" }] }));
    expect((await old).value.workspace).toBe("old");
    expect(current.value).toEqual({ workspace: "new", items: [] });
    expect(calls.map((call) => call.session)).toEqual(["old-session", "new-session"]);
  });

  it("preserves native same-origin forms without leaking callback queries", async () => {
    const page = await secureRequest(
      new Request("http://localhost:3000/"),
      () => new Response("page"),
    );
    expect(page.headers.get("referrer-policy")).toBe("same-origin");
    const link = await secureRequest(
      new Request("http://localhost:3000/?token=canary"),
      () => new Response("page"),
    );
    expect(link.headers.get("referrer-policy")).toBe("no-referrer");
  });
  it("writes the shared presentation cookie and reads product selections", async () => {
    const response = await secureRequest(
      new Request("http://localhost:3000/appearance", {
        method: "POST",
        headers: {
          origin: "http://localhost:3000",
          "content-type": "application/x-www-form-urlencoded",
        },
        body: "mode=dark&palette=amber",
      }),
      () => new Response("unexpected"),
    );
    expect(response.status).toBe(303);
    expect(response.headers.get("set-cookie")).toContain("auth360_appearance=dark.amber; Path=/");
    expect(response.headers.get("set-cookie")).not.toContain("session");
    expect(
      appearance(
        new Request("http://localhost:3000/", {
          headers: { cookie: "auth360_appearance=dark.slate" },
        }),
      ),
    ).toEqual({ mode: "dark", palette: "slate" });
  });
  it("rejects cross-origin mutations before contacting the API", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(
      new Request("http://localhost:3000/auth/logout", {
        method: "POST",
        headers: { origin: "https://foreign.test" },
      }),
      () => new Response("unexpected"),
    );
    expect(response.status).toBe(403);
    expect(fetch).not.toHaveBeenCalled();
  });
  it("rejects duplicate callback state before exchanging a code", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(
      new Request("http://localhost:3000/auth/callback?code=test&state=one&state=two", {
        headers: { cookie: "auth360_platform_login=binding" },
      }),
      () => new Response("unexpected"),
    );
    expect(response.status).toBe(503);
    expect(fetch).not.toHaveBeenCalled();
    expect(response.headers.get("cache-control")).toBe("no-store");
  });
  it("uses HttpOnly local session cookies without returning upstream credentials", async () => {
    const fetch = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ session: "session.fixture", return_path: "/" }), {
        status: 200,
      }),
    );
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(
      new Request("http://localhost:3000/auth/callback?code=fixture-code&state=fixture-state", {
        headers: { cookie: "auth360_platform_login=fixture-binding" },
      }),
      () => new Response("unexpected"),
    );
    expect(response.status).toBe(303);
    expect(response.headers.get("set-cookie")).toContain("HttpOnly; SameSite=Lax");
    expect(response.headers.get("set-cookie")).toContain(
      "auth360_platform_login=; Path=/auth; Max-Age=0",
    );
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.text()).toBe("");
    const options = fetch.mock.calls[0][1];
    expect(options.headers.get("x-auth360-bff-key")).toContain("fixture-bff-key-canary");
    expect(response.headers.get("location")).toBe("/workspaces");
  });
});

it.each(["light", "dark", "system"])(
  "themes cancelled and failed callbacks in %s mode without reflecting callback data",
  async (mode) => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    for (const palette of ["accord360", "emerald", "indigo", "amber", "slate"]) {
      for (const cancelled of [true, false]) {
        const response = await secureRequest(
          new Request(
            `http://localhost:3000/auth/callback?${cancelled ? "error=access_denied&" : ""}state=private-state-canary`,
            { headers: { cookie: `auth360_appearance=${mode}.${palette}` } },
          ),
          () => new Response("unexpected"),
        );
        const html = await response.text();
        expect(response.status).toBe(cancelled ? 200 : 503);
        expect(response.headers.get("cache-control")).toBe("no-store");
        expect(html).toContain(`data-theme="${mode}"`);
        expect(html).toContain(`data-palette="${palette}"`);
        expect(html).toContain('href="/assets/platform.css"');
        expect(html).toContain(cancelled ? "Sign-in cancelled" : "Unable to complete this request");
        expect(html).not.toMatch(/private-state-canary|<script|__TSR/);
      }
    }
    expect(fetch).not.toHaveBeenCalled();
  },
);

it("rejects oversized streamed mutations before reaching server functions", async () => {
  const fetch = vi.fn();
  const next = vi.fn(() => new Response("unexpected"));
  vi.stubGlobal("fetch", fetch);
  const response = await secureRequest(
    new Request("http://localhost:3000/_serverFn/test", {
      method: "POST",
      headers: { origin: "http://localhost:3000" },
      body: "x".repeat(65537),
    }),
    next,
  );
  expect(response.status).toBe(413);
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(next).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();
});

it("bounds a stalled mutation body by a single total deadline", async () => {
  vi.useFakeTimers();
  try {
    const cancel = vi.fn();
    const next = vi.fn(() => new Response("unexpected"));
    const request = new Request("http://localhost:3000/_serverFn/test", {
      method: "POST",
      headers: { origin: "http://localhost:3000" },
      body: new ReadableStream({ cancel }),
      duplex: "half",
    } as RequestInit);
    const result = secureRequest(request, next);
    await vi.advanceTimersByTimeAsync(10001);
    expect((await result).status).toBe(408);
    expect(cancel).toHaveBeenCalled();
    expect(next).not.toHaveBeenCalled();
  } finally {
    vi.useRealTimers();
  }
});

it("preserves bounded request bodies for server functions", async () => {
  const response = await secureRequest(
    new Request("http://localhost:3000/_serverFn/test", {
      method: "POST",
      headers: { origin: "http://localhost:3000" },
      body: '{"input":"safe"}',
    }),
    async (request) => new Response(await request.text()),
  );
  expect(response.status).toBe(200);
  expect(await response.text()).toBe('{"input":"safe"}');
});

it("rejects customer-console origins before using platform credentials", async () => {
  vi.stubEnv("AUTH360_PLATFORM_UI_ENVIRONMENT", "production");
  vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", "https://auth360.example.test");
  const fetch = vi.fn();
  const next = vi.fn(() => new Response("unexpected"));
  vi.stubGlobal("fetch", fetch);
  const response = await secureRequest(
    new Request("https://auth360.example.test/auth/logout", {
      method: "POST",
      headers: {
        origin: "https://customer.auth360.example.test",
        "sec-fetch-site": "same-site",
        cookie: "__Host-auth360_platform_session=fixture-session",
      },
    }),
    next,
  );
  expect(response.status).toBe(403);
  expect(fetch).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});

it("ignores sibling-injectable legacy platform cookies in production", async () => {
  vi.stubEnv("AUTH360_PLATFORM_UI_ENVIRONMENT", "production");
  vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", "https://auth360.example.test");
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  expect(
    await landingSession(
      new Request("https://auth360.example.test/", {
        headers: { cookie: "auth360_platform_session=attacker-session" },
      }),
    ),
  ).toEqual({ signedIn: false });
  expect(fetch).not.toHaveBeenCalled();
});

it("issues production authentication cookies with host-only browser enforcement", async () => {
  vi.stubEnv("AUTH360_PLATFORM_UI_ENVIRONMENT", "production");
  vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", "https://auth360.example.test");
  const fetch = vi.fn().mockResolvedValue(Response.json({ session: "session.fixture" }));
  vi.stubGlobal("fetch", fetch);
  const response = await secureRequest(
    new Request("https://auth360.example.test/auth/callback?code=fixture&state=fixture", {
      headers: { cookie: "__Host-auth360_platform_login=binding" },
    }),
    () => new Response("unexpected"),
  );
  expect(response.status).toBe(303);
  const cookies = response.headers.getSetCookie();
  expect(cookies).toHaveLength(2);
  for (const cookie of cookies) {
    expect(cookie).toMatch(/^__Host-auth360_platform_(session|login)=/);
    expect(cookie).toContain("; Path=/;");
    expect(cookie).toContain("; Secure");
    expect(cookie).toContain("; HttpOnly");
    expect(cookie).not.toContain("Domain=");
  }
});

it("rejects oversized callback queries before any code exchange", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const response = await secureRequest(
    new Request("http://localhost:3000/auth/callback?state=" + "x".repeat(2049)),
    () => new Response("unexpected"),
  );
  expect(response.status).toBe(414);
  expect(fetch).not.toHaveBeenCalled();
});

it("returns a bounded unavailable page when platform configuration is incomplete", async () => {
  vi.stubEnv("AUTH360_PLATFORM_BFF_KEYS", "");
  const fetch = vi.fn();
  const next = vi.fn(() => new Response("unexpected"));
  vi.stubGlobal("fetch", fetch);
  const response = await secureRequest(new Request("http://localhost:3000/"), next);
  expect(response.status).toBe(503);
  expect(response.headers.get("cache-control")).toBe("no-store");
  expect(await response.text()).toContain("Unable to complete this request");
  expect(fetch).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});

describe("production pod health probes", () => {
  beforeEach(() => {
    vi.stubEnv("AUTH360_PLATFORM_UI_ENVIRONMENT", "production");
    vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", "https://auth360cloud.com");
  });

  it("serves internal liveness without an upstream request or session", async () => {
    const fetch = vi.fn();
    const next = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(new Request("http://10.244.3.42:3000/health/live"), next);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("alive");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.has("set-cookie")).toBe(false);
    expect(fetch).not.toHaveBeenCalled();
    expect(next).not.toHaveBeenCalled();
  });

  it("checks the configured API for internal readiness without forwarding credentials", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response("ready"));
    const next = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(new Request("http://10.244.3.42:3000/health/ready"), next);
    expect(response.status).toBe(200);
    expect(fetch).toHaveBeenCalledWith("http://localhost:3001/health/ready", {
      signal: expect.any(AbortSignal),
      redirect: "error",
      cache: "no-store",
    });
    expect(next).not.toHaveBeenCalled();
  });

  it.each([503, 500])("keeps readiness unavailable when the API returns %s", async (status) => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status })));
    const response = await secureRequest(
      new Request("http://10.244.3.42:3000/health/ready"),
      vi.fn(),
    );
    expect(response.status).toBe(503);
  });

  it.each(["/", "/auth/start", "/health/ready/", "/health/ready?next=/workspaces"])(
    "preserves the public origin gate for %s",
    async (path) => {
      const fetch = vi.fn();
      const next = vi.fn();
      vi.stubGlobal("fetch", fetch);
      const response = await secureRequest(new Request("http://10.244.3.42:3000" + path), next);
      expect(response.status).toBe(400);
      expect(fetch).not.toHaveBeenCalled();
      expect(next).not.toHaveBeenCalled();
    },
  );

  it("does not exempt health-path mutations from the origin gate", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(
      new Request("http://10.244.3.42:3000/health/ready", { method: "POST" }),
      vi.fn(),
    );
    expect(response.status).toBe(400);
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("explicit HTTPS ingress forwarding", () => {
  beforeEach(() => {
    vi.stubEnv("AUTH360_PLATFORM_UI_ENVIRONMENT", "production");
    vi.stubEnv("AUTH360_PLATFORM_UI_ORIGIN", "https://auth360cloud.com");
    vi.stubEnv("AUTH360_PLATFORM_UI_TRUST_PROXY", "true");
  });

  it("normalizes the exact public host only after explicit ingress opt-in", async () => {
    const next = vi.fn((request: Request) => new Response(request.url));
    const response = await secureRequest(
      new Request("http://auth360cloud.com/", {
        headers: { "x-forwarded-proto": "https" },
      }),
      next,
    );
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("https://auth360cloud.com/");
  });

  it.each([
    ["http://evil.example/", "https"],
    ["http://auth360cloud.com/", "http"],
    ["http://auth360cloud.com/", "https,http"],
  ])("rejects an untrusted forwarded identity %s %s", async (url, proto) => {
    const next = vi.fn();
    const response = await secureRequest(
      new Request(url, { headers: { "x-forwarded-proto": proto } }),
      next,
    );
    expect(response.status).toBe(400);
    expect(next).not.toHaveBeenCalled();
  });

  it("does not trust forwarded headers by default", async () => {
    vi.stubEnv("AUTH360_PLATFORM_UI_TRUST_PROXY", "");
    const response = await secureRequest(
      new Request("http://auth360cloud.com/", {
        headers: { "x-forwarded-proto": "https" },
      }),
      vi.fn(),
    );
    expect(response.status).toBe(400);
  });

  it("retains exact browser-origin checks for forwarded mutations", async () => {
    const response = await secureRequest(
      new Request("http://auth360cloud.com/auth/logout", {
        method: "POST",
        headers: { "x-forwarded-proto": "https", origin: "https://evil.example" },
      }),
      vi.fn(),
    );
    expect(response.status).toBe(403);
  });
});

describe("hosted handoff continuation", () => {
  const workspace = "816da5da-72b7-498c-abcd-f1785106934b";
  const deployment = "c7dbed32-a2b0-4e78-8b3b-fd5fc7de553c";
  it.each([200, 409])(
    "uses only the authorized persisted server address on handoff %s",
    async (status) => {
      const fetch = vi.fn(async (url: string, init: RequestInit) => {
        expect(new Headers(init.headers).get("x-auth360-session")).toBe("fixture-session");
        if (url.endsWith("/handoff"))
          return Response.json(status === 200 ? { password: "handoff-canary" } : {}, { status });
        return Response.json({
          items: [
            {
              id: deployment,
              product: "customer-identity",
              ui_origin: "https://specific.example.test",
              ui_base_path: "/customer-identity/server",
            },
          ],
          next_cursor: null,
        });
      });
      vi.stubGlobal("fetch", fetch);
      const response = await secureRequest(
        new Request(
          `http://localhost:3000/workspaces/${workspace}/deployments/${deployment}/handoff?redirect=https://evil.test`,
          {
            method: "POST",
            headers: {
              origin: "http://localhost:3000",
              cookie: "auth360_platform_session=fixture-session",
            },
          },
        ),
        () => new Response("unexpected"),
      );
      expect(response.status).toBe(status);
      expect(response.headers.get("cache-control")).toContain("no-store");
      const html = await response.text();
      expect(html).toContain(
        'href="https://specific.example.test/customer-identity/server/admin/login"',
      );
      expect(html).toContain(
        'href="https://specific.example.test/customer-identity/server/admin/recovery"',
      );
      expect(html.includes("handoff-canary")).toBe(status === 200);
      expect(html).not.toContain("evil.test");
      expect(html).not.toContain("fixture-session");
      expect(fetch).toHaveBeenCalledTimes(2);
    },
  );
  it("preserves a revealed password when metadata cannot be read", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/handoff")
          ? Response.json({ password: "saved-canary" })
          : new Response(null, { status: 503 }),
      ),
    );
    const response = await secureRequest(
      new Request(
        `http://localhost:3000/workspaces/${workspace}/deployments/${deployment}/handoff`,
        { method: "POST", headers: { origin: "http://localhost:3000" } },
      ),
      () => new Response("unexpected"),
    );
    const html = await response.text();
    expect(html).toContain("saved-canary");
    expect(html).toContain("administrator address is unavailable");
    expect(html).not.toContain('href="undefined');
  });
});
