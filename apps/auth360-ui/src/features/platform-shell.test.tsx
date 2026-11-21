import { expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { PlatformNavigation } from "./platform-shell";
vi.mock("@tanstack/react-router", () => ({
  useRouterState: () => "/workspaces/example",
  useLoaderData: () => ({ appearance: { mode: "dark", palette: "indigo" } }),
}));
it("shows only role-appropriate destinations and marks the current product", () => {
  for (const role of ["owner", "admin", "developer", "business_analyst", "viewer"]) {
    const html = renderToStaticMarkup(
      <PlatformNavigation
        workspaceId="example"
        role={role}
        title="Example"
        workspaces={[]}
        workspaceListIncomplete={false}
      />,
    );
    expect(html.includes("Create server")).toBe(["owner", "admin", "developer"].includes(role));
    expect(html.includes("Members and settings")).toBe(["owner", "admin"].includes(role));
    expect(html.includes("Activity and reports")).toBe(role !== "viewer");
    expect(html).toContain('aria-current="page"');
    expect(html).toContain("Getting started");
    expect(html).toContain("Coming soon");
    expect(html).not.toContain('href="/workforce-identity');
  }
});
