import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { WorkspaceSelector } from "./workspace-selector";
it("server-renders the current authorized workspace and a bounded-list fallback", () => {
  const html = renderToStaticMarkup(
    <WorkspaceSelector
      workspaces={[{ id: "one", name: "First", role: "viewer", kind: "team", revision: 1 }]}
      currentId="two"
      currentName="Second"
      incomplete
    />,
  );
  expect(html).toContain('value="two" selected=""');
  expect(html).toContain("Second");
  expect(html).toContain("First · viewer");
  expect(html).toContain("More workspaces may be available");
  expect(html).toContain('href="/workspaces"');
});
