import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { PolicyReview } from "./policy-review";
it("names the blocking application with an exact scoped link and visible disabled apply", () => {
  const href =
    "/admin/identity-directories/11111111-1111-4111-8111-111111111111/clients/22222222-2222-4222-8222-222222222222#authentication";
  const html = renderToStaticMarkup(
    <PolicyReview
      current={{
        passkeys_allowed: true,
        passwords_allowed: true,
        passkey_required: false,
        unenrolled_users: 0,
        passkey_only_users: 0,
      }}
      proposed={{ allow_passwords: true, allow_passkeys: false, require_passkey: false }}
      blockers={["Applications still require passkeys."]}
      actions={null}
      back="/edit"
      blockingApplicationCount={1}
      blockingApplications={[{ id: "application", name: "Sales Genie <private>", href }]}
    />,
  );
  expect(html).toContain("Changes cannot be applied");
  expect(html).toContain("Apply changes — blocked");
  expect(html).toContain("disabled");
  expect(html).toContain("Sales Genie &lt;private&gt;");
  expect(html).toContain(`href="${href}"`);
  expect(html).not.toContain('type="submit"');
});
it("does not invent application names for a caller without client read permission", () => {
  const html = renderToStaticMarkup(
    <PolicyReview
      current={{}}
      proposed={{}}
      blockers={["Applications still require passkeys."]}
      actions={null}
      back="/edit"
      blockingApplicationCount={1}
      canReadApplications={false}
    />,
  );
  expect(html).toContain("Application read permission is required");
  expect(html).not.toContain("Review Sales Genie");
});
