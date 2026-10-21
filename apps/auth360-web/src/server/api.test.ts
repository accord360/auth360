import { afterEach, expect, it, vi } from "vite-plus/test";
import { managementApi, unwrap } from "./api.server";
import { readConfig } from "./config.server";

afterEach(() => vi.unstubAllGlobals());

it("handles an empty logout response without requiring JSON", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(null, { status: 204 })));
  const result = await managementApi(readConfig({})).POST("/session/logout", {
    body: { session_handle: "synthetic-server-only-value" },
  });
  expect(unwrap(result)).toBeUndefined();
});

it("forwards only the management cookie and reports bounded API failures", async () => {
  const fetch = vi
    .fn()
    .mockResolvedValue(
      Response.json(
        { error: { code: "FORBIDDEN", message: "Permission denied." } },
        { status: 403 },
      ),
    );
  vi.stubGlobal("fetch", fetch);
  const result = await managementApi(readConfig({}), "synthetic-server-only-value").GET("/tenants");
  const request = fetch.mock.calls[0][0] as Request;
  expect(request.headers.get("cookie")).toBe(
    "auth360_management_session=synthetic-server-only-value",
  );
  expect(request.headers.get("authorization")).toBeNull();
  expect(() => unwrap(result)).toThrow("Permission denied.");
});
