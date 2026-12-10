import { describe, it, expect } from "vitest";
import { readConfig } from "../config/config.server";
import { seal, unseal, cookie, setCookie, mountedCookies } from "./cookies.server";
const env = {
  CUSTOMER_UI_ENVIRONMENT: "local",
  API_URL: "http://api:3002",
  CUSTOMER_UI_PUBLIC_ORIGIN: "http://localhost:3012",
  CUSTOMER_UI_SESSION_KEYS: Buffer.alloc(32, 1).toString("base64url"),
};
describe("server-only configuration and cookies", () => {
  it("exposes local mail capture only through explicit loopback development configuration", () => {
    expect(
      readConfig({ ...env, CUSTOMER_UI_LOCAL_MAILBOX_URL: "http://localhost:3180" })
        .localMailboxUrl,
    ).toBe("http://localhost:3180");
    expect(readConfig(env).localMailboxUrl).toBeUndefined();
    for (const url of [
      "https://mail.example.test",
      "http://localhost:3180/?token=x",
      "http://user:pass@localhost:3180",
      "http://localhost:3180/path",
    ]) {
      expect(() => readConfig({ ...env, CUSTOMER_UI_LOCAL_MAILBOX_URL: url })).toThrow();
    }
    expect(() =>
      readConfig({
        ...env,
        CUSTOMER_UI_ENVIRONMENT: "production",
        CUSTOMER_UI_PUBLIC_ORIGIN: "https://identity.example.test",
        CUSTOMER_UI_LOCAL_MAILBOX_URL: "http://localhost:3180",
      }),
    ).toThrow();
  });
  it("rejects insecure production, absent/ambiguous keys and noncanonical keys", () => {
    for (const override of [
      { CUSTOMER_UI_ENVIRONMENT: "production" },
      { CUSTOMER_UI_SESSION_KEYS: "" },
      { CUSTOMER_UI_SESSION_KEYS_FILE: "/missing" },
      { CUSTOMER_UI_PUBLIC_ORIGIN: "http://evil.example" },
      { API_URL: "http://user:password@api" },
    ])
      expect(() => readConfig({ ...env, ...override })).toThrow();
  });
  it("binds ciphertext to purpose, directory, deployment and expiry", () => {
    const config = readConfig(env),
      value = { token: "canary-bearer" };
    const token = seal(config, "customer_ui_a", value, 60);
    expect(token).not.toContain("canary");
    expect(unseal(config, "customer_ui_a", token)).toEqual(value);
    expect(unseal(config, "customer_ui_b", token)).toBeUndefined();
    expect(unseal(config, "customer_ui_admin", token)).toBeUndefined();
    expect(
      unseal({ ...config, origin: "https://other.test" }, "customer_ui_a", token),
    ).toBeUndefined();
    expect(unseal(config, "customer_ui_a", token + "x")).toBeUndefined();
    expect(
      unseal(config, "customer_ui_a", seal(config, "customer_ui_a", value, -1)),
    ).toBeUndefined();
  });
  it("supports replicas and bounded old-key rotation without process-local identity state", () => {
    const old = readConfig(env),
      token = seal(old, "admin", { token: "secret" }, 60);
    const next = readConfig({
      ...env,
      CUSTOMER_UI_SESSION_KEYS:
        Buffer.alloc(32, 2).toString("base64url") + "," + env.CUSTOMER_UI_SESSION_KEYS,
    });
    expect(unseal(next, "admin", token)).toEqual({ token: "secret" });
    expect(unseal({ ...next, keys: [next.keys[0]] }, "admin", token)).toBeUndefined();
  });
  it("rejects duplicate cookies and makes production sessions host-only secure HttpOnly", () => {
    expect(
      cookie(new Request("http://localhost", { headers: { Cookie: "a=1; a=2" } }), "a"),
    ).toBeUndefined();
    const config = { ...readConfig(env), origin: "https://identity.test" };
    const value = setCookie(config, "session", "sealed", 60);
    expect(value).toContain("HttpOnly");
    expect(value).toContain("SameSite=Lax");
    expect(value).toContain("Secure");
    expect(value).not.toContain("Domain");
  });
});

it("isolates same-origin mounts even when their key material is accidentally shared", () => {
  const a = readConfig({
    ...env,
    CUSTOMER_UI_BASE_PATH: "/customer-identity/11111111-1111-4111-8111-111111111111",
  });
  const b = readConfig({
    ...env,
    CUSTOMER_UI_BASE_PATH: "/customer-identity/22222222-2222-4222-8222-222222222222",
  });
  const token = seal(a, "customer_ui_admin", { token: "private" }, 60);
  expect(unseal(b, "customer_ui_admin", token)).toBeUndefined();
  expect(setCookie(a, "customer_ui_admin", token, 60)).toContain(`Path=${a.basePath}/;`);
  expect(setCookie(a, "auth360_appearance", "dark.indigo", 60)).toContain("Path=/;");
  for (const path of [
    "/",
    "/customer-identity/../admin",
    "//evil.test",
    "/customer-identity/11111111-1111-4111-8111-111111111111/",
  ])
    expect(() => readConfig({ ...env, CUSTOMER_UI_BASE_PATH: path })).toThrow();
});

it("ignores old root cookies and sibling mounts while retaining the current session", () => {
  const config = { ...readConfig(env), basePath: "/customer-identity/platform-auth" };
  const pair = setCookie(config, "customer_ui_browser", "current", 60).split(";")[0];
  expect(
    mountedCookies(
      `customer_ui_browser=old; ${pair}; customer_ui_browser_mount_other=foreign; auth360_appearance=dark.indigo; auth360_locale=hi; auth360_platform_session=private`,
      config,
    ),
  ).toBe("customer_ui_browser=current; auth360_appearance=dark.indigo; auth360_locale=hi");
});
