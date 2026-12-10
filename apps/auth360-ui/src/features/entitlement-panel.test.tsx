import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { EntitlementPanel } from "./entitlement-panel";
import type { Entitlements } from "../server/platform.functions";
const base: Entitlements = {
  plan: "free",
  eligible_products: ["customer-identity"],
  scope: "sponsoring_account",
  used: 1,
  limit: 1,
  remaining: 0,
  over_limit: false,
  policy_revision: 1,
  can_create: false,
  reason: "entitlement_limit_reached",
  is_sponsor: true,
  upgrade_url: null,
  observed_at: "2026-12-09T00:00:00Z",
};
it("displays authoritative aggregate counts and a truthful unavailable upgrade path", () => {
  const html = renderToStaticMarkup(<EntitlementPanel summary={base} />);
  expect(html).toContain("1 retained server used of 1");
  expect(html).toContain("Upgrades are not yet available");
  expect(html).toContain("retained retired servers continue counting");
});
it("does not suggest upgrading for infrastructure capacity or fabricate an unavailable summary", () => {
  const html = renderToStaticMarkup(
    <EntitlementPanel
      summary={{
        ...base,
        plan: "paid",
        limit: 4,
        remaining: 3,
        reason: "capacity_unavailable",
        is_sponsor: false,
      }}
    />,
  );
  expect(html).toContain("Upgrading does not reserve infrastructure");
  expect(html).toContain("Ask the sponsoring account owner");
  expect(renderToStaticMarkup(<EntitlementPanel summary={null} />)).not.toContain("Free");
});

it("uses the authoritative configured paid allowance without adding billing actions", () => {
  const html = renderToStaticMarkup(
    <EntitlementPanel
      summary={{
        ...base,
        plan: "paid",
        used: 2,
        limit: 7,
        remaining: 5,
        reason: null,
        can_create: true,
        upgrade_url: "https://operator.example.test/information",
      }}
    />,
  );
  expect(html).toContain("2 retained servers used of 7");
  expect(html).toContain("https://operator.example.test/information");
  expect(html).toContain("no payment or automatic activation");
  expect(html).not.toContain("<form");
});
it("keeps over-limit resources and collaborator guidance separate from purchasing", () => {
  const html = renderToStaticMarkup(
    <EntitlementPanel
      summary={{ ...base, used: 3, over_limit: true, is_sponsor: false, upgrade_url: null }}
    />,
  );
  expect(html).toContain("Existing servers exceed this allowance and remain preserved");
  expect(html).toContain("Ask the sponsoring account owner");
  expect(html).not.toContain("View upgrade information");
});
