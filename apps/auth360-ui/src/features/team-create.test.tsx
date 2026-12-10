import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { TeamCreate } from "./team-create";
it("explains additional workspaces are unavailable without a creation or upgrade action", () => {
  const html = renderToStaticMarkup(<TeamCreate />);
  expect(html).toContain("Additional workspaces unavailable");
  expect(html).toContain("personal workspace");
  expect(html).toContain("premium subscription");
  expect(html).not.toMatch(/<form|<button|href=/);
});
