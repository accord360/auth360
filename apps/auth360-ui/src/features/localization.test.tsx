import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import {
  currentLocale,
  msg,
  selectLocale,
  plural,
  localized,
  messageRef,
} from "@auth360/ui-localization";
import { localePreference, withLocale } from "@auth360/ui-localization/server";
import {
  ViewerInstant,
  instantDate,
  formatInstant,
  NativeInstant,
} from "@auth360/ui-localization/instant";
const request = (locale: string) =>
  new Request("https://platform.example.test/workspaces", {
    headers: { cookie: `auth360_locale=${locale}` },
  });
it("falls back safely and preserves parameters as text with locale-aware plurals", () => {
  expect(selectLocale(request("unsupported"))).toBe("en");
  expect(
    selectLocale(
      new Request("https://example.test", {
        headers: { "accept-language": "en;q=0.2, en-XA;q=0.9" },
      }),
    ),
  ).toBe("en-XA");
  expect(msg("missing.message", {}, "en-XA")).not.toContain("missing.message");
  expect(msg("locale.label", {}, "en-XA")).toBe("⟦Lángüágë⟧");
  expect(plural("count.servers", 1, {}, "en")).toBe("1 retained server");
  expect(plural("count.servers", 0, {}, "en")).toBe("0 retained servers");
  expect(plural("count.servers", 1200, {}, "en")).toBe("1,200 retained servers");
  const html = renderToStaticMarkup(
    <p>{msg("count.servers.one", { count: "<script>" }, "en-XA")}</p>,
  );
  expect(html).toContain("&lt;script&gt;");
  expect(html).not.toContain("<script>");
});
it("keeps concurrent async locale contexts and module metadata isolated", async () => {
  const metadata = localized({ label: messageRef("locale.label") });
  const work = (locale: string, delay: number) =>
    withLocale(request(locale), async () => {
      await new Promise((resolve) => setTimeout(resolve, delay));
      return [currentLocale(), metadata.label];
    });
  expect(await Promise.all([work("en-XA", 10), work("en", 1)])).toEqual([
    ["en-XA", "⟦Lángüágë⟧"],
    ["en", "Language"],
  ]);
  expect(currentLocale()).toBe("en");
});
it("accepts only supported same-origin local locale preference posts", async () => {
  const post = (value: string, returnTo: string, origin = "https://platform.example.test") =>
    new Request("https://platform.example.test/locale", {
      method: "POST",
      headers: { origin },
      body: new URLSearchParams({ locale: value, return: returnTo }),
    });
  const ok = await localePreference(post("en-XA", "/workspaces"));
  expect(ok?.status).toBe(303);
  expect(ok?.headers.get("location")).toBe("/workspaces");
  expect(ok?.headers.get("set-cookie")).toContain("Secure");
  for (const path of ["//foreign.test/", "/\\foreign.test/", "/workspaces?token=secret"]) {
    expect((await localePreference(post("en", path)))?.status).toBe(400);
  }
  expect((await localePreference(post("unsupported", "/")))?.status).toBe(400);
  expect((await localePreference(post("en", "/", "https://foreign.test")))?.status).toBe(403);
});
it("never guesses a server zone, preserves date-only/durations and formats rollover/DST", () => {
  const value = "2026-12-09T00:30:00Z";
  for (const element of [<ViewerInstant value={value} />, <NativeInstant value={value} />]) {
    const html = renderToStaticMarkup(element);
    expect(html).toContain("Local time pending");
    expect(html).not.toContain("GMT");
    expect(html).toContain(`dateTime="${value.replace("Z", ".000Z")}"`);
  }
  expect(instantDate("2026-12-09")).toBeNull();
  expect(instantDate("01:30:00")).toBeNull();
  expect(instantDate("invalid")).toBeNull();
  expect(formatInstant(value, "Asia/Kolkata", "en")).toContain("Dec 9, 2026");
  expect(formatInstant(value, "Pacific/Honolulu", "en")).toContain("Dec 8, 2026");
  expect(formatInstant("2026-03-08T06:59:00Z", "America/New_York", "en")).toContain(
    "1:59:00 AM EST",
  );
  expect(formatInstant("2026-03-08T07:01:00Z", "America/New_York", "en")).toContain(
    "3:01:00 AM EDT",
  );
  expect(formatInstant(value, "not/a-zone", "en")).toBe("Time unavailable");
});

it("rejects out-of-range epoch instants without throwing during SSR", () => {
  expect(instantDate(Number.MAX_VALUE)).toBeNull();
  expect(formatInstant(Number.MAX_VALUE, "Asia/Kolkata", "en")).toBe("Time unavailable");
  expect(renderToStaticMarkup(<NativeInstant value={Number.MAX_VALUE} />)).toContain(
    "Time unavailable",
  );
});
