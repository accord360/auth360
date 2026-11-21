import type { ReactNode } from "react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vite-plus/test";
import { OperationsPanel } from "./operations-panel";
import { SessionPanel } from "./session-panel";
import { NotificationInbox } from "./notification-center";
const query = vi.hoisted(() => ({
  data: undefined as unknown,
  isError: false,
  isFetching: false,
  refetch: vi.fn(),
}));
vi.mock("@tanstack/react-query", () => ({ useQuery: () => query }));
vi.mock("@/server/operations.functions", () => ({
  getOperations: vi.fn(),
  getSessions: vi.fn(),
  getNotifications: vi.fn(),
  markNotification: vi.fn(),
  revokeSession: vi.fn(),
}));
vi.mock("@tanstack/react-router", () => ({
  Link: ({ to, children }: { to: string; children: ReactNode }) => <a href={to}>{children}</a>,
  useRouter: () => ({ invalidate: vi.fn() }),
}));
afterEach(cleanup);
beforeEach(() => {
  query.data = undefined;
  query.isError = false;
  query.isFetching = false;
  vi.clearAllMocks();
});
it("distinguishes unavailable and forbidden summary sources from an actual zero", () => {
  const initial = {
    summary: {
      state: "available" as const,
      value: {
        sections: [
          { code: "users", state: "available", count: 0 },
          { code: "groups", state: "permission_required", count: null },
          { code: "clients", state: "unavailable", count: null },
        ],
      },
    },
    history: { state: "permission_required" as const, message: "Unavailable" },
  };
  query.data = initial;
  render(<OperationsPanel scope={{ realmId: "rlm_test" }} initial={initial} />);
  expect(screen.getByText("0", { exact: true })).toBeVisible();
  expect(screen.getByText("Permission required", { exact: true })).toBeVisible();
  expect(screen.getByText("Temporarily unavailable", { exact: true })).toBeVisible();
  expect(screen.getByRole("link", { name: "View users" })).toHaveAttribute(
    "href",
    "/realm/rlm_test/users",
  );
  expect(screen.queryByRole("link", { name: "View groups" })).not.toBeInTheDocument();
});
it("read-only session authority cannot activate revocation controls", () => {
  const initial = {
    state: "available" as const,
    value: {
      can_revoke: false,
      can_revoke_all: false,
      next_cursor: null,
      items: [
        {
          id: "russ_example",
          authentication_method: "password",
          authenticated_at: "2026-10-21T00:00:00Z",
          last_activity_at: "2026-10-21T00:00:00Z",
          expires_at: "2099-01-01T00:00:00Z",
          revoked_at: null,
          current: false,
        },
      ],
    },
  };
  query.data = initial;
  render(
    <SessionPanel
      scope={{ realmId: "rlm_test", realmUserId: "rusr_test" }}
      initial={initial}
      userId="usr_test"
    />,
  );
  expect(screen.getByRole("button", { name: "Revoke All Sessions" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Revoke Session" })).toBeDisabled();
  expect(screen.getByText("Active", { exact: true })).toBeVisible();
});
it("an inbox refresh failure suppresses cached source links and read actions", () => {
  const initial = {
    unread_count: 1,
    next_cursor: null,
    items: [
      {
        id: "ntf_test",
        kind: "security",
        title: "Cached private context",
        href: "/tenants/tnt_private",
        created_at: "2026-10-21T00:00:00Z",
        read_at: null,
      },
    ],
  };
  query.data = initial;
  query.isError = true;
  render(<NotificationInbox initial={initial} userId="usr_test" />);
  expect(screen.getByRole("alert")).toHaveTextContent("unavailable");
  expect(screen.queryByText("Cached private context")).not.toBeInTheDocument();
  expect(screen.queryByRole("link")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Mark All Read" })).toBeDisabled();
});
