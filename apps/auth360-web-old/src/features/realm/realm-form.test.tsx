import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vite-plus/test";
import { RealmForm } from "./realm-form";

it("validates a Realm slug before submitting and reports a safe server failure", async () => {
  const submit = vi.fn().mockResolvedValue({ error: "A Realm with this slug already exists." });
  const user = userEvent.setup();
  render(<RealmForm onSubmit={submit} />);
  await user.type(screen.getByLabelText("Realm Name"), "Example");
  await user.type(screen.getByLabelText("Realm Slug"), "Invalid Slug");
  expect(
    await screen.findByText("Use lowercase letters, numbers, and single hyphens."),
  ).toBeVisible();
  expect(screen.getByLabelText("Realm Slug")).toHaveAttribute("aria-invalid", "true");
  expect(screen.getByLabelText("Realm Slug")).toHaveAccessibleDescription(
    "Use lowercase letters, numbers, and single hyphens.",
  );
  expect(submit).not.toHaveBeenCalled();
  await user.clear(screen.getByLabelText("Realm Slug"));
  await user.type(screen.getByLabelText("Realm Slug"), "example");
  expect(screen.getByLabelText("Realm Slug")).toHaveAttribute("aria-invalid", "false");
  await user.click(screen.getByRole("button", { name: "Create Realm" }));
  expect(submit).toHaveBeenCalledWith({ name: "Example", slug: "example" });
  expect(await screen.findByRole("status")).toHaveTextContent(
    "A Realm with this slug already exists.",
  );
});
