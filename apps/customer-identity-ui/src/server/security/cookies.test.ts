import { describe, it, expect } from "vitest";
import { readConfig } from "../config/config.server";
import { seal, unseal, cookie, setCookie } from "./cookies.server";
const env = {
  CUSTOMER_UI_ENVIRONMENT: "local",
  API_URL: "http://api:3002",
  CUSTOMER_UI_PUBLIC_ORIGIN: "http://localhost:3012",
  CUSTOMER_UI_SESSION_KEYS: Buffer.alloc(32, 1).toString("base64url"),
};
describe("server-only configuration and cookies", () => {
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
