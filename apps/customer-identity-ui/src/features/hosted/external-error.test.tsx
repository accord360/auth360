import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { externalSignInError } from "./external-error";

describe("native external sign-in errors", () => {
  it("renders only fixed messages, never arbitrary upstream text", () => {
    for (const reason of [null, "<script>secret-canary</script>", "constructor", "toString"]) {
      expect(externalSignInError(reason, "closed")).toBeNull();
    }
    for (const reason of ["rejected", "invalid", "cancelled", "unavailable"]) {
      const html = renderToStaticMarkup(externalSignInError(reason, "open"));
      expect(html).toContain('role="alert"');
      expect(html).toContain("Sign-in could not be completed");
      expect(html).not.toContain("<script");
    }
  });
  it("explains restricted enrollment without implying identity existence", () => {
    for (const policy of ["closed", "invite_only"]) {
      expect(renderToStaticMarkup(externalSignInError("rejected", policy))).toContain(
        "does not allow new accounts",
      );
    }
    expect(renderToStaticMarkup(externalSignInError("rejected", "open"))).not.toContain(
      "does not allow new accounts",
    );
    expect(renderToStaticMarkup(externalSignInError("cancelled", "closed"))).not.toContain(
      "does not allow new accounts",
    );
  });
});
