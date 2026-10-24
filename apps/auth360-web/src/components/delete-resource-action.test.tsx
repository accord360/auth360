import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vite-plus/test";
import { DeleteResourceAction } from "./delete-resource-action";

const router = vi.hoisted(() => ({ navigate: vi.fn(), invalidate: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({
  useRouter: () => router,
  Link: ({ children, to }: { children: React.ReactNode; to: string }) => (
    <a href={to}>{children}</a>
  ),
}));
vi.mock("sonner", () => ({ toast: { success: vi.fn() } }));

it("prevents duplicate deletion, preserves errors and clears them on cancellation", async () => {
  const user = userEvent.setup();
  let finish!: (value: { error: string | null }) => void;
  const onDelete = vi.fn(
    () =>
      new Promise<{ error: string | null }>((resolve) => {
        finish = resolve;
      }),
  );
  const { unmount } = render(
    <DeleteResourceAction
      kind="User"
      name="Ada"
      description="Remove Ada."
      onDelete={onDelete}
      returnTo="/realm/one/users"
    />,
  );
  await user.click(screen.getByRole("button", { name: "Delete User" }));
  expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
  await user.click(screen.getByRole("button", { name: "Confirm deletion" }));
  expect(screen.getByRole("button", { name: "Deleting…" })).toBeDisabled();
  expect(screen.getByRole("button", { name: "Cancel" })).toBeDisabled();
  await user.keyboard("{Escape}");
  expect(screen.getByRole("alertdialog")).toBeVisible();
  await act(async () => finish({ error: "Remove client access first" }));
  expect(screen.getByRole("alert")).toHaveTextContent("Remove client access first");
  expect(screen.getByRole("link", { name: "Manage clients" })).toHaveAttribute(
    "href",
    "/realm/one/clients",
  );
  expect(router.navigate).not.toHaveBeenCalled();
  expect(onDelete).toHaveBeenCalledTimes(1);
  await user.click(screen.getByRole("button", { name: "Cancel" }));
  await user.click(screen.getByRole("button", { name: "Delete User" }));
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  unmount();
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
});
