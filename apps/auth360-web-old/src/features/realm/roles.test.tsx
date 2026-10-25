import type { ReactNode } from "react";
import { render, screen, cleanup } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vite-plus/test";
import { RoleForm } from "./roles";

vi.mock("@/server/role.functions", () => ({ createRole: vi.fn(), updateRole: vi.fn() }));
vi.mock("@/components/unsaved-changes", () => ({ UnsavedChanges: () => null }));
vi.mock("@tanstack/react-router", () => ({
  useRouter: () => ({ invalidate: vi.fn(), navigate: vi.fn() }),
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));
afterEach(cleanup);

it("explains pending migration without telling the administrator to recreate existing scopes", async () => {
  render(<RoleForm scope={{ realmId: "rlm_example" }} scopes={[]} requiresScopeCutover />);
  await userEvent.type(screen.getByLabelText("Role Name"), "Developer");
  expect(screen.getByRole("status")).toHaveTextContent("scope migration completed");
  expect(screen.getByRole("status")).toHaveTextContent(
    "Existing scopes will appear after migration",
  );
  expect(screen.getByRole("link", { name: "View Resource Servers" })).toHaveAttribute(
    "href",
    "/realm/rlm_example/resources",
  );
  expect(screen.getByRole("button", { name: "Create Role" })).toBeDisabled();
  expect(screen.queryByText(/expected array|Define a Resource Server/)).not.toBeInTheDocument();
});

it("shows resource setup guidance for an active Realm with an empty scope catalog", () => {
  render(<RoleForm scope={{ realmId: "rlm_example" }} scopes={[]} />);
  expect(screen.getByText(/Add a scope to a Resource Server/)).toBeVisible();
  expect(screen.queryByText(/scope migration completed/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Create Role" })).toBeDisabled();
});
