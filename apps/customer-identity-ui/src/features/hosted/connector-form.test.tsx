import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { NativeForm } from "./document";
import { operation } from "../../lib/operations";

describe("native connected-app secret replacement", () => {
  it("preserves safe current values without prefilling or hydrating a secret", () => {
    const html = renderToStaticMarkup(
      <NativeForm
        op={operation("connector_update")}
        action="/native/connector_update"
        csrf="csrf-fixture"
        defaults={{ name: "Calendar", enabled: "true", client_secret: "MUST_NOT_RENDER" }}
        hidden={{ expected_revision: "2", client_id: "google-client" }}
      />,
    );
    expect(html).toContain('method="post"');
    expect(html).toContain('value="Calendar"');
    expect(html).toMatch(/<option value="true" selected="">Yes<\/option>/);
    expect(html).toContain('type="password"');
    expect(html).not.toContain("MUST_NOT_RENDER");
    expect(html).not.toContain("<script");
    expect(html).toContain('name="expected_revision" value="2"');
  });
});

// Multiple provider permissions must survive the native browser value normalization.
it("renders provider scope arrays in an accessible non-hydrated multiline control", () => {
  const html = renderToStaticMarkup(
    <NativeForm
      op={operation("connector_create")}
      action="/native/connector_create"
      csrf="csrf"
      defaults={{ scopes: "openid\nprovider.documents.read" }}
    />,
  );
  expect(html).toMatch(/<textarea[^>]*name="scopes"/);
  expect(html).toContain("openid\nprovider.documents.read");
  expect(html).not.toContain("<script");
});
