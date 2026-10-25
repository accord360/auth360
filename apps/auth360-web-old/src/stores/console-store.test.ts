import { describe, expect, it } from "vitest";
import { createConsoleStore } from "./console-store";

describe("console state isolation", () => {
  it("keeps each SSR request's preferences and context independent", () => {
    const first = createConsoleStore();
    const second = createConsoleStore();
    first.getState().rememberRealm("user-a:tenant-a", "rlm_first");
    first.getState().setSidebarWidth(400);
    expect(second.getState().activeRealms).toEqual({});
    expect(second.getState().sidebarWidth).toBe(256);
  });
  it("preserves independent Realm selections for each user and Tenant", () => {
    const store = createConsoleStore();
    store.getState().rememberRealm("user-a:tenant-a", "rlm_first");
    store.getState().rememberRealm("user-a:tenant-b", "rlm_second");
    store.getState().rememberRealm("user-b:tenant-a", "rlm_third");
    expect(store.getState().activeRealms).toEqual({
      "user-a:tenant-a": "rlm_first",
      "user-a:tenant-b": "rlm_second",
      "user-b:tenant-a": "rlm_third",
    });
  });
});
