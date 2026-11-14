import { expect, it } from "vitest";
import { nativeRoute } from "./hosted.server";
import { seal, sessionName } from "./security/cookies.server";
const directory = "816da5da-72b7-498c-abcd-f1785106934b";
const config = {
  apiUrl: "http://api:3002",
  origin: "http://localhost:3112",
  local: true,
  keys: [Buffer.alloc(32, 1)],
};
it("prompts for fresh login despite a retained directory cookie without clearing administrator sessions", async () => {
  const existing = seal(
    config,
    sessionName(directory),
    { token: "old-session", csrf: "test" },
    3600,
  );
  const request = new Request(
    `http://localhost:3112/authorize?identity_directory_id=${directory}&interaction=a.b.c&prompt=login`,
    {
      headers: { cookie: `${sessionName(directory)}=${existing}; customer_ui_admin=admin-canary` },
    },
  );
  const response = (await nativeRoute(request, config))!;
  expect(response.headers.get("location")).toBe(`/identity-directories/${directory}/login`);
  expect(response.headers.get("set-cookie")).toContain(`${sessionName(directory)}=;`);
  expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
  expect(response.headers.get("set-cookie")).not.toContain("customer_ui_admin=");
});
it("preserves normal relying-party SSO when no prompt is requested", async () => {
  const response = (await nativeRoute(
    new Request(
      `http://localhost:3112/authorize?identity_directory_id=${directory}&interaction=a.b.c`,
    ),
    config,
  ))!;
  expect(response.headers.get("location")).toBe(`/identity-directories/${directory}/authorize`);
  expect(response.headers.get("set-cookie")).not.toContain(`${sessionName(directory)}=`);
});
