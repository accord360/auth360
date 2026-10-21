import type { ReactNode } from "react";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterAll, afterEach, beforeAll, expect, it, vi } from "vite-plus/test";
import { GroupMemberForm } from "./group-member-form";
vi.mock("@tanstack/react-router", () => ({
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));
// jsdom lacks pointer capture and scrolling; real Select behavior is also covered in Playwright.
const browserMethods = [
  "hasPointerCapture",
  "setPointerCapture",
  "releasePointerCapture",
  "scrollIntoView",
] as const;
beforeAll(() => {
  for (const method of browserMethods)
    Object.defineProperty(Element.prototype, method, {
      configurable: true,
      value: vi.fn(() => false),
    });
});
afterAll(() => {
  for (const method of browserMethods) Reflect.deleteProperty(Element.prototype, method);
});
afterEach(cleanup);
const base = {
  members: [],
  usersState: "available" as const,
  usersHref: "/realm/rlm_test/users",
  onSubmit: vi.fn(async () => ({ error: null })),
  onRetry: vi.fn(async () => {}),
};
it("explains activation and links to the pending User instead of showing an empty picker", () => {
  render(
    <GroupMemberForm
      {...base}
      users={[{ id: "rusr_pending", display_name: "Pending User", status: "claim_required" }]}
    />,
  );
  expect(screen.getByRole("status")).toHaveTextContent("No active Realm Users");
  expect(screen.getByRole("region", { name: "Users awaiting activation" })).toHaveTextContent(
    "set their password",
  );
  expect(screen.getByRole("link", { name: "Review Pending User" })).toHaveAttribute(
    "href",
    "/realm/rlm_test/users/rusr_pending",
  );
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Add Member" })).not.toBeInTheDocument();
});
it("only offers active non-members when selecting a User", async () => {
  render(
    <GroupMemberForm
      {...base}
      members={[{ realm_user_id: "rusr_member" }]}
      users={[
        { id: "rusr_active", display_name: "Eligible User", status: "active" },
        { id: "rusr_member", display_name: "Existing Member", status: "active" },
        { id: "rusr_disabled", display_name: "Disabled User", status: "disabled" },
        { id: "rusr_pending", display_name: "Pending User", status: "claim_required" },
      ]}
    />,
  );
  await userEvent.click(screen.getByRole("combobox", { name: "Realm User" }));
  expect(screen.getByRole("option", { name: "Eligible User" })).toBeVisible();
  expect(screen.queryByRole("option", { name: "Existing Member" })).not.toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "Disabled User" })).not.toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "Pending User" })).not.toBeInTheDocument();
});
it("distinguishes missing User-read permission from an empty directory", () => {
  render(<GroupMemberForm {...base} usersState="permission_required" users={[]} />);
  expect(screen.getByRole("status")).toHaveTextContent("permission to view Realm Users");
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
});
it("offers a retry for unavailable User reads", async () => {
  const retry = vi.fn(async () => {});
  render(<GroupMemberForm {...base} usersState="unavailable" users={[]} onRetry={retry} />);
  expect(screen.getByRole("alert")).toHaveTextContent("Unable to load Realm Users");
  await userEvent.click(screen.getByRole("button", { name: "Retry Realm Users" }));
  expect(retry).toHaveBeenCalledOnce();
});
it("explains when every available User already belongs to the Group", () => {
  render(
    <GroupMemberForm
      {...base}
      members={[{ realm_user_id: "rusr_member" }]}
      users={[{ id: "rusr_member", display_name: "Member", status: "active" }]}
    />,
  );
  expect(screen.getByRole("status")).toHaveTextContent("already members");
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
});
