import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vite-plus/test";
import { ClientForm } from "./client-form";

it("validates callbacks, exposes field errors, and prevents repeated pending submission", async () => {
  let finish!: (value: { error: string | null }) => void;
  const submit = vi.fn(
    () =>
      new Promise<{ error: string | null }>((resolve) => {
        finish = resolve;
      }),
  );
  const user = userEvent.setup();
  render(<ClientForm onSubmit={submit} />);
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
  expect(screen.getByRole("button", { name: "Creating…" })).toBeDisabled();
  finish({ error: "You no longer have permission to create Clients." });
  expect(await screen.findByRole("alert")).toHaveTextContent("You no longer have permission");
  expect(screen.getByLabelText("Client Name")).toHaveValue("Example SPA");
});
