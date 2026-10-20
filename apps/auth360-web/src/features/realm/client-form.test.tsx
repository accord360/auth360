import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vite-plus/test";
import type { ReactNode } from "react";
import { createClient } from "@/server/client.functions";
import { ConsoleStoreProvider, createConsoleStore } from "@/stores/console-store";
import { ClientForm } from "./client-form";

vi.mock("@/server/client.functions", () => ({ createClient: vi.fn(), updateClient: vi.fn() }));
vi.mock("@tanstack/react-router", () => ({
  useRouter: () => ({ invalidate: vi.fn(), navigate: vi.fn() }),
  useBlocker: () => ({ status: "idle" }),
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));

it("validates callbacks, exposes field errors, and prevents repeated pending submission", async () => {
  let finish!: (value: Awaited<ReturnType<typeof createClient>>) => void;
  const submit = vi.mocked(createClient).mockImplementation(
    () =>
      new Promise((resolve) => {
        finish = resolve;
      }),
  );
  const user = userEvent.setup();
  render(
    <ConsoleStoreProvider store={createConsoleStore()}>
      <ClientForm scope={{ realmId: "rlm_example" }} mode="create" />
    </ConsoleStoreProvider>,
  );
  await user.tab();
  expect(screen.getByLabelText("Client Name")).toHaveFocus();
  await user.type(screen.getByLabelText("Client Name"), "Example SPA");
  await user.type(screen.getByLabelText("Callback URI"), "https://app.example/*");
  expect(screen.getByLabelText("Callback URI")).toHaveAttribute("aria-invalid", "true");
  expect(screen.getByLabelText("Callback URI")).toHaveAccessibleDescription(/without wildcards/);
  expect(submit).not.toHaveBeenCalled();
  await user.clear(screen.getByLabelText("Callback URI"));
  await user.type(screen.getByLabelText("Callback URI"), "https://app.example/callback");
  screen.getByRole("button", { name: "Create Client" }).focus();
  await user.keyboard("{Enter}");
  expect(submit).toHaveBeenCalledOnce();
  expect(screen.getByRole("button", { name: "Saving…" })).toBeDisabled();
  finish({ id: null, error: "You no longer have permission to create Clients." });
  expect(await screen.findByRole("alert")).toHaveTextContent("You no longer have permission");
  expect(screen.getByLabelText("Client Name")).toHaveValue("Example SPA");
});
