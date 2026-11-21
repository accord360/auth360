import { afterEach, expect, it, vi } from "vite-plus/test";
import { authRoute } from "./auth.server";
import { readConfig } from "./config.server";
import { secureRequest } from "./security.server";

const config = readConfig({});
const handle = `aix.${"syntheticfixture".repeat(4)}`;
const recovery = `rcv.${"syntheticfixture".repeat(4)}`;
afterEach(() => vi.unstubAllGlobals());

it("shows the same bounded failure for expired and malformed hosted interactions", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue(
        Response.json({ error: { code: "UNAUTHORIZED", message: "Unavailable" } }, { status: 401 }),
      ),
  );
  const expired = await authRoute(
    new Request(`http://localhost/login?interaction=${handle}`),
    config,
  );
  const malformed = await authRoute(
    new Request("http://localhost/login?interaction=invalid"),
    config,
  );
  expect(expired?.status).toBe(404);
  expect(await expired!.text()).toBe(await malformed!.text());
});

it("uses only the API-bound continuation when consent fields are tampered", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValue(
      Response.json({ redirect_to: "https://app.example/callback?code=synthetic" }),
    );
  vi.stubGlobal("fetch", fetch);
  const result = await authRoute(
    new Request("http://localhost/auth/interaction/consent", {
      method: "POST",
      body: new URLSearchParams({
        interaction: handle,
        approve: "true",
        redirect_uri: "https://attacker.example",
        scope: "other:scope",
      }),
    }),
    config,
  );
  expect(result?.status).toBe(303);
  expect(result?.headers.get("location")).toBe("https://app.example/callback?code=synthetic");
  expect(await (fetch.mock.calls[0][0] as Request).json()).toEqual({ approve: true });
});

it("does not echo rejected hosted credentials or hydrate the login document", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json(
        { error: { code: "INVALID_CREDENTIALS", message: "Invalid" } },
        { status: 401 },
      ),
    )
    .mockResolvedValueOnce(
      Response.json({ stage: "awaiting_login", client_name: "Example App", scopes: [] }),
    );
  vi.stubGlobal("fetch", fetch);
  const result = await authRoute(
    new Request("http://localhost/auth/interaction/login", {
      method: "POST",
      body: new URLSearchParams({
        interaction: handle,
        email: "synthetic@example.test",
        password: "Synthetic-rejected-password-Aa1!",
      }),
    }),
    config,
  );
  const html = await result!.text();
  expect(html).toContain("Email or password is incorrect");
  expect(html).not.toContain("synthetic@example.test");
  expect(html).not.toContain("Synthetic-rejected-password-Aa1!");
  expect(html).not.toContain("$tsr");
  expect(html).not.toContain('type="module"');
});

it("keeps consumed/expired recovery failures indistinguishable and excludes input secrets", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue(
        Response.json(
          { error: { code: "INVALID_CREDENTIALS", message: "Invalid" } },
          { status: 401 },
        ),
      ),
  );
  const result = await authRoute(
    new Request("http://localhost/recover", {
      method: "POST",
      body: new URLSearchParams({ token: recovery, password: "Synthetic-recovery-password-Aa1!" }),
    }),
    config,
  );
  const malformed = await authRoute(
    new Request("http://localhost/recover?token=malformed"),
    config,
  );
  const html = await result!.text();
  expect(html).toBe(await malformed!.text());
  expect(html).not.toContain(recovery);
  expect(html).not.toContain("Synthetic-recovery-password-Aa1!");
});

it("allows application redirects only from credential-free consent documents and retains origin checks", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValue(
      Response.json({ stage: "awaiting_consent", client_name: "Example App", scopes: [] }),
    );
  vi.stubGlobal("fetch", fetch);
  const consent = await secureRequest(
    new Request(`http://localhost/login?interaction=${handle}`),
    () => new Response("unused"),
  );
  expect(consent.headers.get("content-security-policy")).toContain(
    "form-action 'self' https: http:",
  );
  expect(await consent.text()).not.toContain('type="password"');
  const login = await secureRequest(
    new Request("http://localhost/login"),
    () => new Response("unused"),
  );
  expect(login.headers.get("content-security-policy")).toContain("form-action 'self';");
  const refused = await secureRequest(
    new Request("http://localhost/auth/interaction/consent", {
      method: "POST",
      headers: { Origin: "https://attacker.example", "Sec-Fetch-Site": "cross-site" },
      body: new URLSearchParams({ interaction: handle, approve: "true" }),
    }),
    () => new Response("unused"),
  );
  expect(refused.status).toBe(403);
  expect(fetch).toHaveBeenCalledOnce();
});
