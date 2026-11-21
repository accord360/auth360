import { afterEach, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import {
  createScopeCatalogLoader,
  mergeScopeSelection,
  parsePublishedScopes,
} from "./scope-catalog.server";
import { ScopeSelection } from "../features/hosted/scope-selection";

afterEach(() => vi.restoreAllMocks());
it("loads public Google suggestions without credentials and coalesces a bounded cache", async () => {
  let time = 0;
  const transport = vi.fn<typeof fetch>().mockResolvedValue(
    Response.json({
      auth: {
        oauth2: { scopes: { "provider.extra.read": { description: "Read additional data" } } },
      },
    }),
  );
  const load = createScopeCatalogLoader(transport, () => time);
  const [first, second] = await Promise.all([load("google_gmail"), load("google_gmail")]);
  expect(first).toEqual(second);
  expect(transport).toHaveBeenCalledTimes(1);
  expect(first.state).toBe("published");
  expect(first.options).toContainEqual({
    value: "provider.extra.read",
    description: "Read additional data",
  });
  const [url, options] = transport.mock.calls[0];
  expect(url).toBe("https://gmail.googleapis.com/$discovery/rest?version=v1");
  expect(options).toMatchObject({
    credentials: "omit",
    redirect: "error",
    headers: { Accept: "application/json" },
  });
  expect(options?.signal).toBeInstanceOf(AbortSignal);
  expect(JSON.stringify(options)).not.toMatch(/authorization|cookie|secret/i);
  time = 3599999;
  await load("google_gmail");
  expect(transport).toHaveBeenCalledTimes(1);
  time = 3600001;
  await load("google_gmail");
  expect(transport).toHaveBeenCalledTimes(2);
});
it("uses Salesforce's published scopes and rejects malformed or excessive scope metadata", () => {
  expect(
    parsePublishedScopes("salesforce", { scopes_supported: ["openid", "custom.service.read"] }),
  ).toContainEqual({ value: "custom.service.read", description: "" });
  for (const scopes_supported of [
    [],
    ["bad scope"],
    [null],
    Array.from({ length: 129 }, (_, i) => `scope.${i}`),
  ])
    expect(() => parsePublishedScopes("salesforce", { scopes_supported })).toThrow();
});
it("falls back safely on unavailable, malformed, wrong-type and oversized metadata", async () => {
  for (const response of [
    new Response("unavailable", { status: 503 }),
    new Response("<html/>", { headers: { "content-type": "text/html" } }),
    Response.json({}),
    new Response("{".repeat(524289), { headers: { "content-type": "application/json" } }),
  ]) {
    const load = createScopeCatalogLoader(vi.fn<typeof fetch>().mockResolvedValue(response));
    const result = await load("google_calendar");
    expect(result.state).toBe("fallback");
    expect(result.options.some((option) => option.value === "openid")).toBe(true);
  }
});
it("caches failures briefly and leaves unsupported/custom services manual without URL discovery", async () => {
  let time = 0;
  const transport = vi.fn<typeof fetch>().mockRejectedValue(new Error("network unavailable"));
  const load = createScopeCatalogLoader(transport, () => time);
  for (const kind of ["oauth2", "untrusted", "__proto__", "constructor"])
    expect(await load(kind)).toEqual({ state: "manual", options: [] });
  expect(transport).not.toHaveBeenCalled();
  await load("salesforce");
  await load("salesforce");
  expect(transport).toHaveBeenCalledTimes(1);
  time = 30001;
  await load("salesforce");
  expect(transport).toHaveBeenCalledTimes(2);
});
it("merges exact selected and custom tokens without granting a fetched catalog automatically", () => {
  const form = new FormData();
  form.append("scope_choice", "openid");
  form.append("scope_choice", "read:mail");
  form.set("scopes", "custom.read\nread:mail\nREAD:mail");
  expect(mergeScopeSelection(form)).toEqual(["READ:mail", "custom.read", "openid", "read:mail"]);
  for (const scopes of [
    "bad scope",
    "bad\\scope",
    'bad"scope',
    "x".repeat(257),
    Array.from({ length: 21 }, (_, i) => `s${i}`).join("\n"),
    "",
  ]) {
    const invalid = new FormData();
    invalid.set("scopes", scopes);
    expect(() => mergeScopeSelection(invalid)).toThrow();
  }
});
it("retains saved custom scopes, checks only selected permissions and renders no hydrated controls", () => {
  const html = renderToStaticMarkup(
    <ScopeSelection
      catalog={{
        state: "published",
        options: [
          { value: "openid", description: "" },
          { value: "read:mail", description: "Read mail" },
          { value: "write:mail", description: "Write mail" },
        ],
      }}
      value={"openid\nread:mail\ncustom.read"}
    />,
  );
  expect(html.match(/checked=""/g)).toHaveLength(2);
  expect(html).toContain("custom.read</textarea>");
  expect(html).toContain("Additional scopes (manual)");
  expect(html).not.toContain("<script");
  expect(html).toContain("not permissions already granted");
});
