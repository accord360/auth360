import { afterEach, expect, it, vi } from "vitest";
import { nativeRoute } from "./hosted.server";
const directory = "816da5da-72b7-498c-abcd-f1785106934b";
const config = {
  apiUrl: "http://api:3002",
  origin: "http://localhost:3112",
  local: true,
  keys: [Buffer.alloc(32, 1)],
};
afterEach(() => vi.unstubAllGlobals());
for (const kind of ["login", "signup"] as const) {
  for (const passwords of [true, false]) {
    it(`${kind} projects password allowance ${passwords} alongside optional passkeys`, async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn(
          async () =>
            new Response(
              JSON.stringify({
                name: "Methods",
                signup_policy: "open",
                passwords_allowed: passwords,
                passkeys_allowed: true,
                passkey_required: false,
                providers: [],
              }),
              { headers: { "content-type": "application/json" } },
            ),
        ),
      );
      const response = (await nativeRoute(
        new Request(`${config.origin}/identity-directories/${directory}/${kind}`),
        config,
      ))!;
      const html = await response.text();
      expect(response.status).toBe(200);
      expect(html.includes('name="password"')).toBe(passwords);
      expect(html).toContain(`/passkeys/${kind}`);
      if (kind === "login") expect(html.includes("Forgot password?")).toBe(passwords);
      expect(html).not.toContain("access_token");
    });
  }
}
it("passkey requirement suppresses password fallback and password recovery", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            name: "Methods",
            signup_policy: "open",
            passwords_allowed: true,
            passkeys_allowed: true,
            passkey_required: true,
            providers: [],
          }),
          { headers: { "content-type": "application/json" } },
        ),
    ),
  );
  const html = await (await nativeRoute(
    new Request(`${config.origin}/identity-directories/${directory}/login`),
    config,
  ))!.text();
  expect(html).not.toContain('name="password"');
  expect(html).not.toContain("Forgot password?");
  expect(html).toContain("Sign in with a passkey");
});
