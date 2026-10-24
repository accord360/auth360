import { afterEach, expect, it, vi } from "vite-plus/test";
import { federationRoute } from "./federation.server";
import { readConfig } from "./config.server";

const config = readConfig({});
const session = `mss.${"syntheticfixture".repeat(4)}`;
const request = (path: string, form?: Record<string, string>) =>
  new Request(`http://localhost${path}`, {
    headers: { Cookie: `auth360_management_session=${session}` },
    ...(form ? { method: "POST", body: new URLSearchParams(form) } : {}),
  });
afterEach(() => vi.unstubAllGlobals());

it("keeps provider secrets write-only in a native authorized form", async () => {
  const secret = "synthetic-provider-secret-never-render";
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json([]))
    .mockResolvedValueOnce(
      Response.json({ error: { code: "CONFLICT", message: "Reload provider" } }, { status: 409 }),
    );
  vi.stubGlobal("fetch", fetch);
  const response = await federationRoute(
    request("/management/login-providers/new", {
      name: "Google",
      kind: "google",
      issuer: "https://accounts.google.com",
      client_id: "client",
      client_secret: secret,
      enabled: "on",
    }),
    config,
  );
  const html = await response!.text();
  expect(html).toContain("Reload provider");
  expect(html).toContain('data-slot="field"');
  expect(html).not.toContain(secret);
  expect(html).not.toContain(session);
  expect(html).not.toContain('type="module"');
  expect(await (fetch.mock.calls[1][0] as Request).json()).toMatchObject({ client_secret: secret });
});

it("persists the password reminder across requests and suppresses it under policy", async () => {
  const data = {
    has_password: false,
    local_password_allowed: true,
    password_setup_recommended: true,
    identities: [],
  };
  vi.stubGlobal(
    "fetch",
    vi.fn().mockImplementation(() => Promise.resolve(Response.json(data))),
  );
  for (let n = 0; n < 2; n++) {
    const response = await federationRoute(request("/account/security"), config);
    const html = await response!.text();
    expect(html).toContain("Set up a password");
    expect(html).not.toContain(session);
    expect(html).not.toContain("$tsr");
  }
  data.local_password_allowed = false;
  data.password_setup_recommended = false;
  const response = await federationRoute(request("/account/security"), config);
  expect(await response!.text()).not.toContain('name="password"');
});

it("forwards enrollment only server-side and renders the resolved reminder after redirect", async () => {
  const password = "synthetic-enrollment-password-never-render";
  const fetch = vi
    .fn()
    .mockResolvedValueOnce(Response.json(true))
    .mockResolvedValueOnce(
      Response.json({
        has_password: true,
        local_password_allowed: true,
        password_setup_recommended: false,
        identities: [],
      }),
    );
  vi.stubGlobal("fetch", fetch);
  const saved = await federationRoute(
    request("/account/security", { action: "password", password }),
    config,
  );
  expect(saved!.status).toBe(303);
  expect(await (fetch.mock.calls[0][0] as Request).json()).toEqual({
    session_handle: session,
    password,
  });
  const html = await (await federationRoute(request("/account/security"), config))!.text();
  expect(html).toContain("A local password is enrolled");
  expect(html).not.toContain(password);
  expect(html).not.toContain("Set up a password");
});

it("rejects an unbound callback before contacting the API", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const html = await (await federationRoute(
    request("/auth/federation/management/callback?code=secret&state=state"),
    config,
  ))!.text();
  expect(html).toContain("expired or was declined");
  expect(fetch).not.toHaveBeenCalled();
  expect(html).not.toContain("code=secret");
});

it("binds starts to an HttpOnly cookie and uses the API continuation", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValue(
      Response.json({ authorization_url: "https://accounts.google.com/authorize?state=opaque" }),
    );
  vi.stubGlobal("fetch", fetch);
  const response = await federationRoute(
    request("/auth/federation/management/start", {
      provider_id: "idp_test",
      intent: "login",
      return_to: "https://attacker.example",
    }),
    config,
  );
  expect(response!.headers.get("location")).toBe(
    "https://accounts.google.com/authorize?state=opaque",
  );
  expect(response!.headers.get("set-cookie")).toContain("HttpOnly; SameSite=Lax");
  expect(await (fetch.mock.calls[0][0] as Request).json()).not.toHaveProperty("return_to");
});

it("reports unavailable provider custody without exposing submitted credentials", async () => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValueOnce(Response.json([]))
      .mockResolvedValueOnce(
        Response.json(
          { error: { code: "UNAVAILABLE_CAPABILITY", message: "secret custody unavailable" } },
          { status: 503 },
        ),
      ),
  );
  const response = await federationRoute(
    request("/tenants/tnt_test/realms/rlm_test/login-providers/new", {
      name: "Google",
      kind: "google",
      issuer: "https://accounts.google.com",
      client_id: "client",
      client_secret: "synthetic-secret",
    }),
    config,
  );
  expect(response!.status).toBe(303);
  expect(response!.headers.get("Location")).toBe(
    "/tenants/tnt_test/realms/rlm_test/login-providers/new?error=storage_unavailable",
  );
  expect(await response!.text()).not.toContain("synthetic-secret");
});

it.each([403, 404])("renders management provider access guidance for HTTP %s", async (status) => {
  vi.stubGlobal(
    "fetch",
    vi
      .fn()
      .mockResolvedValue(
        Response.json(
          { error: { code: "NOT_FOUND", message: "login provider not found" } },
          { status },
        ),
      ),
  );
  const response = await federationRoute(request("/management/login-providers"), config);
  expect(response!.status).toBe(status);
  expect(response!.headers.get("Content-Type")).toContain("text/html");
  const html = await response!.text();
  expect(html).toContain("platform-administrator access");
  expect(html).toContain("open your Realm");
  expect(html).toContain('href="/console"');
  expect(html).not.toContain(session);
  expect(html).not.toContain('name="client_secret"');
});

it("renders sign-in guidance without a management session", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const response = await federationRoute(
    new Request("http://localhost/management/login-providers"),
    config,
  );
  expect(response!.status).toBe(401);
  expect(await response!.text()).toContain('href="/login"');
  expect(fetch).not.toHaveBeenCalled();
});
