import { describe, expect, it, vi } from "vitest";
import { logoutPage } from "./logout.server";
import { administratorBase, handoffPage } from "./handoff.server";
import { invitationPage } from "./invitation.server";

vi.mock("../styles/app.css?url", () => ({ default: "/assets/platform.css" }));

describe("native sensitive pages", () => {
  it("renders the one-time handoff without executable or hydration payloads", () => {
    const html = handoffPage("workspace-id", 'secret-canary<"&', {
      mode: "dark",
      palette: "indigo",
    });
    expect(html).toContain('data-theme="dark"');
    expect(html).toContain('data-palette="indigo"');
    expect(html).toContain("secret-canary&lt;&quot;&amp;");
    expect(html).toContain("readOnly");
    expect(html).not.toMatch(/<script|__TSR|dehydrated|localStorage/i);
    expect(html).toContain("cannot be retrieved again");
  });
  it("does not invent a replacement credential when handoff is unavailable", () => {
    const html = handoffPage("workspace-id");
    expect(html).toContain("Initial password unavailable");
    expect(html).not.toContain("readOnly");
    expect(html).toContain("operator");
  });
  it("requires explicit native acceptance and escapes workspace names", () => {
    const html = invitationPage({
      workspace_name: '<script>alert("x")</script>',
      role: "business_analyst",
    });
    expect(html).toContain('action="/invitations/accept" method="post"');
    expect(html).toContain("business analyst");
    expect(html).not.toContain("<script");
    expect(html).not.toContain('name="token"');
    expect(html).not.toContain('name="role"');
  });
});

it("keeps direct sign-out confirmation themed and native without hydration", () => {
  const html = logoutPage({ mode: "dark", palette: "emerald" });
  expect(html).toContain('data-palette="emerald"');
  expect(html).toContain('href="/assets/platform.css"');
  expect(html).toMatch(/<form(?=[^>]*method="post")(?=[^>]*action="\/auth\/logout")[^>]*>/);
  expect(html).toContain('href="/workspaces"');
  expect(html).not.toMatch(/<script|__TSR|dehydrated/i);
});

describe("administrator handoff destinations", () => {
  it.each(["https://server.example.test", "http://localhost:3000"])(
    "preserves the server origin and mount for %s",
    (origin) => {
      const base = administratorBase(origin, "/customer-identity/fixture")!;
      for (const password of [undefined, "one-time-canary"]) {
        const html = handoffPage("workspace-id", password, undefined, base);
        expect(html).toContain(`href="${base}/login"`);
        expect(html).toContain(`href="${base}/recovery"`);
        expect(html).toContain("Recover administrator access");
        expect(html).toContain("initial password was never changed");
        expect(html).toContain("workspace membership alone cannot reset this password");
        expect(html).not.toMatch(/<script|__TSR|dehydrated/i);
      }
    },
  );
  it.each([
    ["javascript:alert(1)", ""],
    ["https://user:secret@server.test", ""],
    ["https://server.test/?next=evil", ""],
    ["http://public.test", ""],
    ["https://server.test", "//evil.test"],
    ["https://server.test", "/../admin"],
    ["https://server.test", "/%2f/evil"],
  ])("omits invalid deployment metadata %s %s", (origin, path) => {
    expect(administratorBase(origin, path)).toBeUndefined();
  });
  it("supports root-mounted public servers", () => {
    expect(administratorBase("https://server.test", "")).toBe("https://server.test/admin");
  });
});
