import { afterEach, expect, it, vi } from "vite-plus/test";
import { custodyRoute } from "./custody.server";
import { readConfig } from "./config.server";
import { secureRequest } from "./security.server";
const config = readConfig({});
const session = `mss.${"syntheticfixture".repeat(4)}`;
const path = "/tenants/tnt_test/realms/rlm_test/secrets/new";
const headers = {
  cookie: `auth360_management_session=${session}`,
  origin: "http://localhost:3002",
};
afterEach(() => vi.unstubAllGlobals());
it("renders credential entry without hydration or stored values", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(Response.json({ secret_storage_available: true })),
  );
  const response = await custodyRoute(
    new Request(`http://localhost:3002${path}`, { headers }),
    config,
  );
  const html = await response!.text();
  expect(html).toContain('type="password"');
  expect(html).toContain('method="post"');
  expect(html).not.toContain('type="module"');
  expect(html).not.toContain("__TSR");
});
it("omits rejected submitted credentials from the response", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ secret_storage_available: true }))
    .mockResolvedValueOnce(
      Response.json(
        { error: { code: "UNAVAILABLE", message: "synthetic-rejected-credential" } },
        { status: 503 },
      ),
    );
  vi.stubGlobal("fetch", fetch);
  const response = await custodyRoute(
    new Request(`http://localhost:3002${path}`, {
      method: "POST",
      headers,
      body: new URLSearchParams({
        label: "Salesforce",
        purpose: "api_key",
        value: "synthetic-rejected-credential",
      }),
    }),
    config,
  );
  const html = await response!.text();
  expect(html).toContain("Unable to store the credential");
  expect(html).not.toContain("synthetic-rejected-credential");
});
it("rejects cross-origin credential submissions before any upstream request", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const response = await secureRequest(
    new Request(`http://localhost:3002${path}`, {
      method: "POST",
      headers: { ...headers, origin: "https://foreign.example" },
      body: "value=canary",
    }),
    () => new Response("unexpected"),
  );
  expect(response.status).toBe(403);
  expect(fetch).not.toHaveBeenCalled();
  expect(response.headers.get("cache-control")).toBe("no-store");
});
