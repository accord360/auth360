import { afterEach, describe, expect, it, vi } from "vite-plus/test";
import { readConfig } from "./config.server";
import { establishSession, safeReturnTo, sessionHandle } from "./auth.server";
import { secureRequest } from "./security.server";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("runtime configuration", () => {
  it("fails closed outside local development without explicit trusted configuration", () => {
    expect(() => readConfig({ NODE_ENV: "production" })).toThrow();
    expect(() => readConfig({ ENVIRONMENT: "prod", API_URL: "http://api:3001" })).toThrow();
    expect(() =>
      readConfig({ ENVIRONMENT: "local", AUTH360_UI_ACCESS_MODE: "standalone" }),
    ).toThrow();
    expect(() =>
      readConfig({ ENVIRONMENT: "local", API_URL: "http://user:password@api:3001" }),
    ).toThrow();
  });
});

describe("compatible management sessions", () => {
  it.each([
    "https://evil.test",
    "//evil.test",
    "/\\evil.test",
    "/tenants/ok\r\nSet-Cookie: x",
    "/auth/logout",
  ])("rejects unsafe return target %s", (target) => {
    expect(() => safeReturnTo(target)).toThrow();
  });
  it("accepts a supported deep link and creates compatible cookie attributes", () => {
    expect(safeReturnTo("/tenants/tnt_example?tab=realms")).toBe("/tenants/tnt_example?tab=realms");
    const response = establishSession(
      readConfig({ ENVIRONMENT: "local" }),
      `mss.${"a".repeat(43)}`,
      new Date(Date.now() + 300_000).toISOString(),
      "/console",
    );
    const cookies = response.headers.getSetCookie();
    expect(cookies[0]).toContain("Path=/; SameSite=Lax;");
    expect(cookies[0]).toContain("HttpOnly");
    expect(cookies[1]).not.toContain("HttpOnly");
    expect(() => establishSession(readConfig({}), "invalid", "invalid", "/console")).toThrow();
    expect(() => sessionHandle(new Request("http://127.0.0.1:3002/console"))).toThrow();
  });
});

describe("server boundary", () => {
  it.each(["GET", "POST"])("accepts a wrapped development %s request", async (method) => {
    vi.stubEnv("ENVIRONMENT", "local");
    const native = new Request("http://127.0.0.1:3002/example", {
      method,
      headers: { Origin: "http://127.0.0.1:3002" },
      ...(method === "POST" ? { body: "wrapped body" } : {}),
    });
    const wrapped = new Proxy(native, {
      get(target, property) {
        const value = Reflect.get(target, property, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const response = await secureRequest(wrapped, async (request) => {
      expect(request.headers.get("X-Request-ID")).toMatch(/^[0-9a-f-]{36}$/);
      expect(await request.text()).toBe(method === "POST" ? "wrapped body" : "");
      return new Response("rendered");
    });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("rendered");
  });
  it("preserves bounded request correlation across native auth and upstream calls", async () => {
    vi.stubEnv("ENVIRONMENT", "local");
    const id = "123e4567-e89b-42d3-a456-426614174000";
    const fetch = vi
      .fn()
      .mockResolvedValue(
        Response.json({ error: { code: "UNAUTHORIZED", message: "Invalid" } }, { status: 401 }),
      );
    vi.stubGlobal("fetch", fetch);
    const response = await secureRequest(
      new Request("http://127.0.0.1:3002/auth/authenticate", {
        method: "POST",
        headers: { Origin: "http://127.0.0.1:3002", "X-Request-ID": id },
        body: new URLSearchParams({
          email: "synthetic@example.test",
          password: "Synthetic-private-password-Aa1!",
        }),
      }),
      vi.fn(),
    );
    expect(response.headers.get("X-Request-ID")).toBe(id);
    expect((fetch.mock.calls[0][0] as Request).headers.get("X-Request-ID")).toBe(id);
    const generated = await secureRequest(
      new Request("http://127.0.0.1:3002/health", {
        headers: { "X-Request-ID": "synthetic-private-header-value" },
      }),
      vi.fn(),
    );
    expect(generated.headers.get("X-Request-ID")).toMatch(/^[0-9a-f-]{36}$/);
    expect(generated.headers.get("X-Request-ID")).not.toContain("private");
  });
  it("accepts loopback aliases in local development and same-origin forms with an opaque Origin", async () => {
    vi.stubEnv("ENVIRONMENT", "local");
    const next = vi.fn().mockResolvedValue(new Response("ok"));
    const local = await secureRequest(
      new Request("http://localhost:3002/example", {
        method: "POST",
        headers: { Origin: "http://localhost:3002", "Sec-Fetch-Site": "same-origin" },
      }),
      next,
    );
    const form = await secureRequest(
      new Request("http://127.0.0.1:3002/example", {
        method: "POST",
        headers: { Origin: "null", "Sec-Fetch-Site": "same-origin" },
      }),
      next,
    );
    const crossSite = await secureRequest(
      new Request("http://127.0.0.1:3002/example", {
        method: "POST",
        headers: { Origin: "null", "Sec-Fetch-Site": "cross-site" },
      }),
      next,
    );
    expect(local.status).toBe(200);
    expect(form.status).toBe(200);
    expect(crossSite.status).toBe(403);
  });
  it("rejects cross-site writes before calling upstream or the application", async () => {
    vi.stubEnv("ENVIRONMENT", "local");
    const next = vi.fn();
    const response = await secureRequest(
      new Request("http://127.0.0.1:3002/auth/authenticate", {
        method: "POST",
        headers: { Origin: "https://evil.test", "Sec-Fetch-Site": "cross-site" },
        body: "password=synthetic",
      }),
      next,
    );
    expect(response.status).toBe(403);
    expect(next).not.toHaveBeenCalled();
  });
  it("bounds streaming writes and adds no-store/security headers", async () => {
    vi.stubEnv("ENVIRONMENT", "local");
    const next = vi.fn();
    const response = await secureRequest(
      new Request("http://127.0.0.1:3002/operation", {
        method: "POST",
        headers: { Origin: "http://127.0.0.1:3002" },
        body: "x".repeat(1024 * 1024 + 1),
      }),
      next,
    );
    expect(response.status).toBe(413);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(next).not.toHaveBeenCalled();
  });
  it("reports upstream readiness failure without changing liveness", async () => {
    vi.stubEnv("ENVIRONMENT", "local");
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("not ready", { status: 503 })));
    const next = vi.fn();
    const live = await secureRequest(new Request("http://127.0.0.1:3002/health"), next);
    const ready = await secureRequest(new Request("http://127.0.0.1:3002/ready"), next);
    expect(live.status).toBe(200);
    expect(ready.status).toBe(503);
    expect(next).not.toHaveBeenCalled();
  });
  it("checks readiness without following redirects and sanitizes transport failures", async () => {
    vi.stubEnv("ENVIRONMENT", "local");
    const upstream = vi
      .fn()
      .mockResolvedValueOnce(new Response("ok"))
      .mockResolvedValueOnce(
        new Response(null, { status: 302, headers: { Location: "https://example.test" } }),
      )
      .mockRejectedValueOnce(new Error("synthetic-private-upstream-detail"));
    vi.stubGlobal("fetch", upstream);
    const next = vi.fn();
    const ready = () => secureRequest(new Request("http://127.0.0.1:3002/ready"), next);
    expect((await ready()).status).toBe(200);
    expect((await ready()).status).toBe(503);
    const failed = await ready();
    expect(failed.status).toBe(503);
    expect(await failed.text()).not.toContain("synthetic-private-upstream-detail");
    expect(upstream).toHaveBeenCalledWith(expect.stringMatching(/\/ready$/), {
      redirect: "manual",
      signal: expect.any(AbortSignal),
      headers: { "X-Request-ID": expect.stringMatching(/^[0-9a-f-]{36}$/) },
    });
    expect(next).not.toHaveBeenCalled();
  });
  it("serves a sanitized unavailable response when production configuration is incomplete", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("ENVIRONMENT", "prod");
    vi.stubEnv("AUTH360_UI_SECURE_COOKIES", "false");
    const next = vi.fn();
    const response = await secureRequest(new Request("https://console.example.test/health"), next);
    expect(response.status).toBe(503);
    expect(await response.text()).toBe("Auth360 is temporarily unavailable.");
    expect(next).not.toHaveBeenCalled();
  });
});
