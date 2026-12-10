import { afterEach, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ManagementConsole } from "@auth360/customer-identity-console";
import { operations } from "../lib/operations";
import { loadPage } from "./console.server";
import { dispatch } from "./api/dispatch.generated";
import { context, allowed } from "./security/context.server";
vi.mock("./config/config.server", () => ({
  readConfig: () => ({ origin: "http://localhost:3012", keys: [Buffer.alloc(32, 1)] }),
}));
vi.mock("./security/context.server", () => ({ context: vi.fn(), allowed: vi.fn() }));
vi.mock("./api/dispatch.generated", () => ({ dispatch: vi.fn() }));
const directory = "11111111-1111-4111-8111-111111111111";
afterEach(() => vi.resetAllMocks());
for (const status of ["active", "disabled", "retired"]) {
  for (const writable of [true, false]) {
    it(`offers only permitted directory actions for ${status}, writable=${writable}`, async () => {
      vi.mocked(context).mockResolvedValue({
        current: { token: "session", csrf: "csrf" },
        authority: {},
      } as never);
      vi.mocked(allowed).mockImplementation((op) => op.method === "GET" || writable);
      vi.mocked(dispatch).mockImplementation(
        async (_config, _token, id) =>
          ({
            response: new Response(),
            data:
              id === "read"
                ? {
                    id: directory,
                    name: "Directory",
                    status,
                    revision: 17,
                    signup_policy: "closed",
                  }
                : { items: [] },
          }) as never,
      );
      const page = await loadPage(
        new Request("http://localhost:3012"),
        `/admin/identity-directories/${directory}`,
      );
      expect(page.actions.map((a) => a.id).sort()).toEqual(
        !writable || status === "retired"
          ? []
          : ["update", ...(status === "active" ? ["disable"] : ["enable"]), "retire"].sort(),
      );
      for (const action of page.actions) expect(action.defaults.expected_revision).toBe(17);
      if (writable && status !== "retired")
        expect(page.actions.find((a) => a.id === "retire")?.impact).toContain(
          "cannot be enabled or edited again",
        );
      const html = renderToStaticMarkup(
        <ManagementConsole
          page={page}
          operations={Object.fromEntries(operations.map((op) => [op.id, op]))}
          submit={async () => ({ ok: true })}
          refresh={async () => {}}
        />,
      );
      if (status === "retired") {
        expect(html).toContain("Directory permanently retired");
        expect(html).toContain("cannot be enabled or edited again");
        expect(html).not.toContain("Enable directory");
        expect(html).not.toContain("Disable directory");
        expect(html).not.toContain("Retire directory");
      }
    });
  }
}
