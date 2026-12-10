import { withLocale } from "@auth360/ui-localization/server";
import { msg } from "@auth360/ui-localization";
import { it, expect, vi, afterEach } from "vitest";
import { secureRequest } from "./request.server";
vi.mock("../../styles/app.css?url", () => ({ default: "/assets/customer.css" }));
afterEach(() => vi.unstubAllEnvs());
it("keeps readiness available outside the public mount", async () => {
  vi.stubEnv("CUSTOMER_UI_ENVIRONMENT", "local");
  vi.stubEnv("CUSTOMER_UI_PUBLIC_ORIGIN", "http://localhost:3000");
  vi.stubEnv("CUSTOMER_UI_BASE_PATH", "/customer-identity/platform-auth");
  vi.stubEnv("CUSTOMER_UI_SESSION_KEYS", Buffer.alloc(32, 1).toString("base64url"));
  vi.stubEnv("API_URL", "http://api:3002");
  const transport = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("ready"));
  try {
    const response = await secureRequest(
      {
        url: "http://localhost:3012/health/ready",
        method: "GET",
        headers: new Headers(),
        body: null,
        signal: new AbortController().signal,
      } as Request,
      () => new Response("unexpected"),
    );
    expect(await response.text()).toBe("ready");
    expect(response.status).toBe(200);
    expect(transport).toHaveBeenCalledOnce();
  } finally {
    transport.mockRestore();
  }
});

it.each(["light", "dark"])("preserves %s appearance and mount assets on errors", async (mode) => {
  vi.stubEnv("CUSTOMER_UI_ENVIRONMENT", "local");
  vi.stubEnv("CUSTOMER_UI_PUBLIC_ORIGIN", "http://localhost:3000");
  vi.stubEnv("CUSTOMER_UI_BASE_PATH", "/customer-identity/platform-auth");
  vi.stubEnv("CUSTOMER_UI_SESSION_KEYS", Buffer.alloc(32, 1).toString("base64url"));
  vi.stubEnv("API_URL", "http://api:3002");
  for (const palette of ["emerald", "indigo", "amber", "slate"]) {
    const response = await secureRequest(
      new Request(
        "http://localhost:3000/customer-identity/platform-auth/identity-directories/816da5da-72b7-498c-abcd-f1785106934b/authorize",
        { headers: { cookie: `auth360_appearance=${mode}.${palette}` } },
      ),
      () => new Response("unexpected"),
    );
    const html = await response.text();
    expect(response.status).toBe(400);
    expect(html).toContain(`data-theme="${mode}"`);
    expect(html).toContain(`data-palette="${palette}"`);
    expect(html).toContain("/customer-identity/platform-auth/assets/");
  }
});

it("persists the shared language preference through a managed mount without forwarding platform authority", async () => {
  vi.stubEnv("CUSTOMER_UI_ENVIRONMENT", "local");
  vi.stubEnv("CUSTOMER_UI_PUBLIC_ORIGIN", "http://localhost:3000");
  vi.stubEnv("CUSTOMER_UI_BASE_PATH", "/customer-identity/platform-auth");
  vi.stubEnv("CUSTOMER_UI_SESSION_KEYS", Buffer.alloc(32, 1).toString("base64url"));
  vi.stubEnv("API_URL", "http://api:3002");
  const mount = "/customer-identity/platform-auth";
  const post = new Request("http://localhost:3000" + mount + "/locale", {
    method: "POST",
    headers: { origin: "http://localhost:3000" },
    body: new URLSearchParams({ locale: "hi", return: "/admin/account" }),
  });
  const saved = await withLocale(post, () => secureRequest(post, () => new Response("unexpected")));
  expect(saved.status).toBe(303);
  expect(saved.headers.get("location")).toBe(mount + "/admin/account");
  expect(saved.headers.get("set-cookie")).toContain("auth360_locale=hi; Path=/;");
  const request = new Request("http://localhost:3000" + mount + "/admin/account", {
    headers: { cookie: "auth360_locale=hi; auth360_platform_session=private" },
  });
  const response = await withLocale(request, () =>
    secureRequest(request, (safe) => {
      expect(safe.headers.get("cookie")).toContain("auth360_locale=hi");
      expect(safe.headers.get("cookie")).not.toContain("auth360_platform_session");
      return new Response(`<html><body>${msg("locale.label")}</body></html>`, {
        headers: { "content-type": "text/html" },
      });
    }),
  );
  const html = await response.text();
  expect(html).toContain('lang="hi"');
  expect(html).toContain("भाषा");
});
