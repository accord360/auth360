import { expect, it } from "vitest";
import { readIntent, saveIntent, type CreationIntent } from "./creation-intent";
it("recovers the same payload/key after remount and rejects edited uncertain intent", () => {
  const values = new Map<string, string>();
  const storage = {
    getItem: (key: string) => values.get(key) ?? null,
    setItem: (key: string, value: string) => {
      values.set(key, value);
    },
  };
  const intent: CreationIntent = {
    workspace: "workspace-a",
    name: "First",
    administrator_identifier: "a@example.test",
    idempotency_key: "00000000-0000-4000-8000-000000000001",
  };
  saveIntent(storage, intent);
  expect(readIntent(storage, "workspace-a")).toEqual(intent);
  saveIntent(storage, intent);
  expect(() => saveIntent(storage, { ...intent, name: "Edited" })).toThrow(
    "Resolve the prior request",
  );
  expect(readIntent(storage, "workspace-b")).toBeNull();
  expect(values.size).toBe(1);
});
