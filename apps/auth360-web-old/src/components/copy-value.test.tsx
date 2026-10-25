import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vite-plus/test";
import { CopyValue } from "@auth360/identity-core-ui/components/copy-value";

it("copies the exact displayed integration value and makes clipboard denial retryable", async () => {
  const user = userEvent.setup();
  const write = vi.spyOn(navigator.clipboard, "writeText");
  const value = "https://issuer.example/realms/finsnap?exact=a%2Fb";
  render(<CopyValue value={value} label="Issuer" />);
  write.mockRejectedValueOnce(new Error("Synthetic browser clipboard denial"));
  await user.click(screen.getByRole("button", { name: "Copy Issuer" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Unable to copy");
  await user.click(screen.getByRole("button", { name: "Copy Issuer" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Copied");
  expect(write).toHaveBeenLastCalledWith(value);
  expect(await navigator.clipboard.readText()).toBe(value);
});
