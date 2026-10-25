import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ConsentPermissions } from "./consent";
import { document } from "./document";

it("explains standard scopes and preserves unknown permissions without interpreting markup", () => {
  const html = renderToStaticMarkup(
    <ConsentPermissions
      scopes={["openid", "profile", "email", "offline_access", "custom:<script>"]}
    />,
  );
  expect(html).toContain("Confirm your identity");
  expect(html).toContain("View your email address");
  expect(html).toContain("Maintain access when you are away");
  expect(html).toContain("custom:&lt;script&gt;");
  expect(html).not.toContain("<script>");
});
it("renders the branded consent document without hydration or executable scripts", async () => {
  const response = document(
    "Example wants access",
    <ConsentPermissions scopes={["openid"]} />,
    200,
    true,
  );
  const html = await response.text();
  expect(html).toContain('aria-labelledby="consent-title"');
  expect(html).toContain("Auth360");
  expect(html).toContain("max-w-lg");
  expect(html).not.toContain("<script");
  expect(response.headers.get("Content-Security-Policy")).toContain("script-src 'none'");
});
