import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ConsentAccount, ConsentPermissions } from "./consent";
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
it("renders the branded consent document without hydration and with a CSP-authorized locale enhancement", async () => {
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
  expect(html).not.toMatch(/<script[^>]*src=/);
  expect(html).toContain('data-locale-auto-submit=""');
  expect(response.headers.get("Content-Security-Policy")).toContain("script-src 'sha256-");
});

it("labels the approving customer and escapes account details in a native switch form", () => {
  const html = renderToStaticMarkup(
    <ConsentAccount
      displayName={"Customer <script>"}
      identifier="customer@example.test"
      csrf="csrf-canary"
      restartRequired
    />,
  );
  expect(html).toContain("Customer approving this request");
  expect(html).toContain("Customer &lt;script&gt;");
  expect(html).toContain("customer@example.test");
  expect(html).toContain('name="_action"');
  expect(html).toContain('value="switch_account"');
  expect(html).toContain('method="post"');
  expect(html).toContain("Switching accounts cancels this request");
  expect(html).not.toContain("<script");
});
