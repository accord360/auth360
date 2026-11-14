import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { GettingStarted } from "./getting-started";
import type { Deployment } from "../server/platform.functions";
const server = (status: string) => ({ id: "test-server", status }) as Deployment;
it("does not offer mutations or credentials to read-only roles", () => {
  for (const role of ["viewer", "business_analyst"]) {
    const html = renderToStaticMarkup(
      <GettingStarted workspaceId="workspace" role={role} items={[server("ready")]} />,
    );
    expect(html).toContain("Ask a workspace Owner");
    expect(html).not.toContain('href="/customer-identity/');
    expect(html).not.toContain('href="/workspaces/workspace/new"');
  }
});
it("distinguishes runtime readiness, ongoing work and recoverable failures", () => {
  const render = (status: string) =>
    renderToStaticMarkup(
      <GettingStarted workspaceId="workspace" role="owner" items={[server(status)]} />,
    );
  expect(render("ready")).toContain("Ready does not mean");
  expect(render("provisioning")).toContain("in progress");
  expect(render("failed")).toContain("then use Retry");
  expect(render("stopped")).toContain("retained configuration and data");
});

it("uses persisted HTTPS endpoints for a ready Kubernetes server", () => {
  const item = {
    ...server("ready"),
    ui_origin: "https://demo.example.test",
    ui_base_path: "/customer-identity/fixture",
  };
  const html = renderToStaticMarkup(
    <GettingStarted workspaceId="workspace" role="owner" items={[item]} />,
  );
  expect(html).toContain(
    'href="https://demo.example.test/customer-identity/fixture/admin/identity-directories"',
  );
  expect(html).not.toContain("localhost");
});
