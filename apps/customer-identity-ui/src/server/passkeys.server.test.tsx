import { afterEach, expect, it, vi } from "vitest";
import { passkeyRoute } from "./passkeys.server";
import { seal } from "./security/cookies.server";
const directory = "816da5da-72b7-498c-abcd-f1785106934b";
const config = {
  apiUrl: "http://api:3002",
  origin: "http://localhost:3112",
  local: true,
  keys: [Buffer.alloc(32, 1)],
};
const browser = "passkey-browser-canary";
const browserCookie = () => `customer_ui_browser=${seal(config, "browser", browser, 3600)}`;
afterEach(() => vi.unstubAllGlobals());

it("captures email links without consuming proof and keeps it out of HTML and redirect URLs", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const response = (await passkeyRoute(
    new Request(
      `${config.origin}/identity-directories/${directory}/passkey_signup?token=mail-proof-canary`,
      { headers: { cookie: browserCookie() } },
    ),
    config,
  ))!;
  expect(response.status).toBe(303);
  expect(response.headers.get("location")).toBe(
    `/identity-directories/${directory}/passkeys/verify`,
  );
  expect(response.headers.get("set-cookie")).not.toContain("mail-proof-canary");
  expect(fetch).not.toHaveBeenCalled();
});
it("rejects another browser's restricted enrollment before making an API call", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const flow = seal(
    config,
    `passkeys:${directory}`,
    { browser: "different-browser", kind: "signup", grant: "restricted-canary" },
    600,
  );
  const request = new Request(
    `${config.origin}/identity-directories/${directory}/passkeys/register`,
    {
      method: "POST",
      headers: {
        cookie: `${browserCookie()}; customer_passkey_${directory}=${flow}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ _csrf: browser, name: "My key" }),
    },
  );
  await expect(passkeyRoute(request, config)).rejects.toMatchObject({ status: 401 });
  expect(fetch).not.toHaveBeenCalled();
});
it("renders only public ceremony options with a fixed CSP-authorized controller", async () => {
  const flow = seal(
    config,
    `passkeys:${directory}`,
    { browser, kind: "signup", grant: "restricted-canary" },
    600,
  );
  vi.stubGlobal(
    "fetch",
    vi.fn(async (request: Request) => {
      expect(request.headers.get("x-passkey-grant")).toBe("restricted-canary");
      expect(request.headers.get("x-customer-browser")).toBe(browser);
      return new Response(
        JSON.stringify({
          ceremony_id: directory,
          public_options: {
            publicKey: {
              challenge: "public-challenge",
              rp: { id: "localhost" },
              user: { id: "public-handle" },
            },
          },
        }),
        { headers: { "content-type": "application/json" } },
      );
    }),
  );
  const response = (await passkeyRoute(
    new Request(`${config.origin}/identity-directories/${directory}/passkeys/register`, {
      method: "POST",
      headers: {
        cookie: `${browserCookie()}; customer_passkey_${directory}=${flow}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ _csrf: browser, name: "My key" }),
    }),
    config,
  ))!;
  const html = await response.text();
  expect(html).toContain("public-challenge");
  expect(html).not.toContain("restricted-canary");
  expect(html).not.toContain("server_state");
  expect(html).not.toContain("access_token");
  expect(html).not.toContain('type="module"');
  expect(html).toContain("<noscript>");
  expect(response.headers.get("content-security-policy")).toMatch(/script-src 'sha256-/);
  expect(response.headers.get("content-security-policy")).not.toContain("unsafe-inline");
});

it("rejects password injection and duplicate native fields before sending signup", async () => {
  const fetch = vi.fn();
  vi.stubGlobal("fetch", fetch);
  const form = new URLSearchParams({
    _csrf: browser,
    identifier: "owner@example.test",
    display_name: "Owner",
    password: "must-never-enter-this-flow",
  });
  const request = () =>
    new Request(`${config.origin}/identity-directories/${directory}/passkeys/signup`, {
      method: "POST",
      headers: { cookie: browserCookie(), "content-type": "application/x-www-form-urlencoded" },
      body: form,
    });
  await expect(passkeyRoute(request(), config)).rejects.toMatchObject({ status: 400 });
  form.delete("password");
  form.append("identifier", "different@example.test");
  await expect(passkeyRoute(request(), config)).rejects.toMatchObject({ status: 400 });
  expect(fetch).not.toHaveBeenCalled();
});
