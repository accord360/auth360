import type { ReactNode } from "react";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vite-plus/test";
import { updateResource } from "@/server/resource.functions";
import { ConsoleStoreProvider, createConsoleStore } from "@/stores/console-store";
import { ResourceSettings } from "./resource-settings";

vi.mock("@/server/resource.functions", () => ({
  updateResource: vi.fn(),
  createResource: vi.fn(),
}));
vi.mock("@tanstack/react-router", () => ({
  useRouter: () => ({ invalidate: vi.fn(), navigate: vi.fn() }),
  useBlocker: () => ({ status: "idle" }),
  Link: ({ children, to }: { children: ReactNode; to: string }) => <a href={to}>{children}</a>,
}));
it("retains the draft's revision if newer props arrive and preserves inputs on conflict", async () => {
  const save = vi
    .mocked(updateResource)
    .mockResolvedValue({ error: "The resource changed since it was read.", conflict: true });
  const store = createConsoleStore();
  const resource = {
    id: "res_example",
    slug: "example",
    name: "Original",
    audience: "https://api.example.test",
    status: "active",
    require_dpop: false,
    config_revision: 1,
    scopes: [],
    scope_count: 0,
  };
  const scope = { realmId: "rlm_example" };
  const user = userEvent.setup();
  const view = render(
    <ConsoleStoreProvider store={store}>
      <ResourceSettings scope={scope} mode="edit" resource={resource} />
    </ConsoleStoreProvider>,
  );
  await user.clear(screen.getByLabelText("Resource Name"));
  await user.type(screen.getByLabelText("Resource Name"), "My Draft");
  view.rerender(
    <ConsoleStoreProvider store={store}>
      <ResourceSettings
        scope={scope}
        mode="edit"
        resource={{ ...resource, name: "Concurrent Change", config_revision: 2 }}
      />
    </ConsoleStoreProvider>,
  );
  await user.click(screen.getByRole("button", { name: "Save Resource Server" }));
  expect(save).toHaveBeenCalledWith({
    data: {
      scope,
      resourceId: resource.id,
      input: {
        name: "My Draft",
        audience: resource.audience,
        status: "active",
        require_dpop: false,
        expected_revision: 1,
      },
    },
  });
  expect(await screen.findByRole("alert")).toHaveTextContent("changed since it was read");
  expect(screen.getByLabelText("Resource Name")).toHaveValue("My Draft");
  expect(screen.getByRole("button", { name: "Reload Current Values" })).toBeVisible();
});
