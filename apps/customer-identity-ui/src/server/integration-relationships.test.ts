import { expect, it, vi } from "vitest";
import { integrationRelationships } from "./integration-relationships";
const agents = [
  { id: "a", client_id: "client-a", name: "Agent A", enabled: true },
  { id: "b", client_id: "client-b", name: "Agent B", enabled: true },
];
const read = vi.fn(async (op: string, params?: Record<string, string>) =>
  op === "agent_list"
    ? { items: agents }
    : {
        items: [
          {
            connector_id: params?.agent_id === "a" ? "calendar" : "salesforce",
            name: "Same name",
            scopes: ["openid"],
            authorization_duration_seconds: 600,
            enabled: true,
          },
        ],
      },
);
it("uses client identity instead of display names and reads only matching bindings", async () => {
  read.mockClear();
  const result = await integrationRelationships("admin_client_read", "client-a", true, read);
  expect(result.agents.map((a) => a.id)).toEqual(["a"]);
  expect(read.mock.calls).toHaveLength(2);
});
it("associates only the exact connector, even when configuration names match", async () => {
  const result = await integrationRelationships("connector_read", "salesforce", true, read);
  expect(result.agents.map((a) => a.id)).toEqual(["b"]);
});
it("does not read relationships without source permission", async () => {
  const reader = vi.fn();
  expect(
    (await integrationRelationships("connector_read", "salesforce", false, reader)).state,
  ).toBe("forbidden");
  expect(reader).not.toHaveBeenCalled();
});
it("does not confuse incomplete or failed catalogs with empty configuration", async () => {
  for (const reader of [
    async () => {
      throw new Error("unavailable");
    },
    async () => ({ items: [], next_cursor: "more" }),
  ]) {
    expect(
      (await integrationRelationships("connector_read", "salesforce", true, reader)).state,
    ).toBe("unavailable");
  }
});
