import { afterEach, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import english from "../../../../packages/auth360-ui-localization/src/en.json";
import hindi from "../../../../packages/auth360-ui-localization/src/hi.json";
import {
  currentLocale,
  fieldLabel,
  localized,
  messageRef,
  msg,
  normalizeLocale,
  number,
  plural,
  publicLocales,
  selectLocale,
  validationErrors,
} from "@auth360/ui-localization";
import { withLocale, localePreference } from "@auth360/ui-localization/server";
import { LocaleControls } from "@auth360/ui-localization/controls";
import { formatInstant } from "@auth360/ui-localization/instant";
import { catalog } from "../lib/catalog.generated";
import { nativeRoute } from "./hosted.server";
vi.mock("../styles/app.css?url", () => ({ default: "/assets/customer.css" }));
afterEach(() => vi.unstubAllGlobals());
const request = (locale: string) =>
  new Request("https://example.test/workspaces", {
    headers: { cookie: `auth360_locale=${locale}` },
  });
it("has exact semantic key and placeholder parity with Hindi text", () => {
  expect(Object.keys(hindi).sort()).toEqual(Object.keys(english).sort());
  for (const [key, value] of Object.entries(english)) {
    expect(key).toMatch(/^[a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)*$/);
    expect(key).not.toMatch(/^text\.[a-f0-9]+$/);
    expect((hindi[key as keyof typeof hindi].match(/\{\w+\}/g) ?? []).sort(), key).toEqual(
      (value.match(/\{\w+\}/g) ?? []).sort(),
    );
  }
  expect(
    Object.values(hindi).filter((value) => /[\u0900-\u097f]/.test(value)).length,
  ).toBeGreaterThan(1500);
  expect(msg("noConfigurationsMatchSearch", {}, "hi")).toMatch(/[\u0900-\u097f]/);
  expect(msg("missing.message", {}, "hi")).toBe("Message unavailable");
});
it("selects Hindi variants and weighted preferences with persisted cookie precedence", async () => {
  expect(publicLocales).toEqual(["en", "hi"]);
  expect(normalizeLocale("hi-IN")).toBe("hi");
  expect(normalizeLocale("hi-fake<script>")).toBe("en");
  expect(
    selectLocale(
      new Request("https://example.test", {
        headers: { "accept-language": "fr, en;q=0.2, hi-IN;q=0.9" },
      }),
    ),
  ).toBe("hi");
  expect(
    selectLocale(
      new Request("https://example.test", {
        headers: { cookie: "auth360_locale=en", "accept-language": "hi" },
      }),
    ),
  ).toBe("en");
  const response = await localePreference(
    new Request("https://example.test/locale", {
      method: "POST",
      headers: { origin: "https://example.test" },
      body: new URLSearchParams({ locale: "hi", return: "/workspaces" }),
    }),
  );
  expect(response?.status).toBe(303);
  expect(response?.headers.get("location")).toBe("/workspaces");
  const cookie = response!.headers.get("set-cookie")!;
  expect(cookie).toContain("Secure");
  expect(
    selectLocale(new Request("https://example.test/workspaces", { headers: { cookie } })),
  ).toBe("hi");
});
it("keeps lazy generated metadata isolated across concurrent languages", async () => {
  const metadata = localized({ label: messageRef("displayName") });
  const work = (locale: string) =>
    withLocale(request(locale), async () => {
      await new Promise((resolve) => setTimeout(resolve, locale === "hi" ? 5 : 1));
      const field = catalog.find((operation) => operation.id === "administrator_invite")!.fields[0];
      return {
        locale: currentLocale(),
        label: metadata.label,
        field: field.label,
        name: field.name,
      };
    });
  const [en, hi, pseudo] = await Promise.all([work("en"), work("hi"), work("en-XA")]);
  expect(en.label).toBe(english.displayName);
  expect(hi.label).toBe(hindi.displayName);
  expect(hi.field).toBe(hindi.displayName);
  expect(en.field).toBe(english.displayName);
  expect(pseudo.field).toContain("⟦");
  expect(hi.name).toBe("display_name");
  expect(currentLocale()).toBe("en");
});
it("renders public controls, escaped parameters, validation and Hindi Intl output", () =>
  withLocale(request("hi"), () => {
    const controls = renderToStaticMarkup(<LocaleControls returnTo="/workspaces" />);
    expect(controls).toContain("हिन्दी");
    expect(controls).toMatch(/value="hi"[^>]*lang="hi"[^>]*selected/);
    expect(controls).not.toContain('value="en-XA"');
    expect(controls).toContain('value="/workspaces"');
    expect(number(1234567)).toBe(new Intl.NumberFormat("hi").format(1234567));
    expect(plural("count.servers", 2)).toMatch(/[\u0900-\u097f]/);
    expect(fieldLabel("display_name")).toBe(hindi.displayName);
    expect(
      validationErrors([
        { code: "too_small", origin: "string", minimum: 4, message: "Too small" },
      ])[0].message,
    ).toContain("4");
    expect(validationErrors([{ format: "email", message: "Invalid email" }])[0].message).toBe(
      hindi.enterValidEmailAddress,
    );
    const html = renderToStaticMarkup(
      <p>{msg("reviewApplicationAuthentication", { name: "<script>" })}</p>,
    );
    expect(html).toContain("&lt;script&gt;");
    expect(html).not.toContain("<script>");
    expect(formatInstant("2026-12-09T00:30:00Z", "Pacific/Honolulu", "hi")).toContain("8");
    expect(formatInstant("2026-12-09T00:30:00Z", "Asia/Kolkata", "hi")).toContain("9");
  }));
it.each(["en", "hi"] as const)(
  "renders real hosted login in %s without changing security names",
  async (locale) => {
    const directory = "816da5da-72b7-498c-abcd-f1785106934b";
    const config = {
      apiUrl: "http://api:3002",
      origin: "http://localhost:3112",
      local: true,
      keys: [Buffer.alloc(32, 1)],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              name: "Auth360 platform",
              signup_policy: "open",
              passwords_allowed: true,
              passkeys_allowed: true,
              passkey_required: false,
              providers: [],
            }),
            { headers: { "content-type": "application/json" } },
          ),
      ),
    );
    const req = new Request(`${config.origin}/identity-directories/${directory}/login`, {
      headers: { cookie: `auth360_locale=${locale}` },
    });
    const response = await withLocale(req, () => nativeRoute(req, config));
    expect(response?.status).toBe(200);
    const html = await response!.text();
    expect(html).toContain(`lang="${locale}"`);
    expect(html).toContain(`name="password"`);
    expect(html).toContain(msg("locale.change", {}, locale));
    expect(html).toContain("Auth360 platform");
    expect(html).not.toContain("Message unavailable");
    expect(html).not.toContain("@auth360-text:");
  },
);

it.each(["en", "hi"] as const)(
  "renders native consent in %s with unchanged authority and user data",
  async (locale) => {
    const { seal, sessionName } = await import("./security/cookies.server");
    const directory = "816da5da-72b7-498c-abcd-f1785106934b",
      interaction = "c7dbed32-a2b0-4e78-8b3b-fd5fc7de553c";
    const config = {
      apiUrl: "http://api:3002",
      origin: "http://localhost:3112",
      local: true,
      keys: [Buffer.alloc(32, 1)],
    };
    const browser = "browser-proof-canary";
    const cookies = [
      `auth360_locale=${locale}`,
      `customer_ui_browser=${seal(config, "browser", browser, 600)}`,
      `customer_interaction_${directory}=${seal(config, `customer_interaction_${directory}`, { handle: `${interaction}.binding.csrf`, browser }, 600)}`,
      `${sessionName(directory)}=${seal(config, sessionName(directory), { token: "customer-session-canary", csrf: "session-csrf-canary" }, 600)}`,
    ];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const req = input as Request;
        expect(req.headers.get("Authorization")).toBe("Bearer customer-session-canary");
        return Response.json(
          new URL(req.url).pathname.endsWith("/me")
            ? {
                id: directory,
                display_name: "Customer <name>",
                identifier: "customer@example.test",
                revision: 1,
              }
            : {
                client_name: "Sales Genie",
                redirect_uri: "https://rp.example/callback",
                scopes: ["openid"],
                organization_id: null,
                delegation: null,
                authenticated: false,
              },
        );
      }),
    );
    const req = new Request(`${config.origin}/identity-directories/${directory}/authorize`, {
      headers: { cookie: cookies.join("; ") },
    });
    const response = await withLocale(req, () => nativeRoute(req, config));
    const html = await response!.text();
    expect(response?.status).toBe(200);
    expect(html).toContain(msg("customerApprovingRequest", {}, locale));
    expect(html).toContain("Customer &lt;name&gt;");
    expect(html).toContain("Sales Genie");
    expect(html).toContain('name="_csrf"');
    expect(html).not.toContain("customer-session-canary");
    expect(html).not.toContain("@auth360-text:");
    expect(html).not.toContain("Message unavailable");
  },
);

it("accepts opaque native form origins only with browser-confirmed same-origin metadata", async () => {
  for (const site of ["same-origin", "cross-site", "same-site", ""]) {
    const response = await localePreference(
      new Request("https://example.test/locale", {
        method: "POST",
        headers: { origin: "null", "sec-fetch-site": site },
        body: new URLSearchParams({ locale: "hi", return: "/workspaces" }),
      }),
    );
    expect(response?.status).toBe(site === "same-origin" ? 303 : 403);
  }
});
