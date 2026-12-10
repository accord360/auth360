import { expect, it } from "vitest";
import { externalNavigation } from "../features/hosted/document";

it("keeps trusted navigation automatic and usable without scripts", async () => {
  const target = "https://application.example.test/callback?code=fixture&state=fixture";
  const response = externalNavigation(target);
  const html = await response.text();
  expect(response.status).toBe(200);
  expect(response.headers.get("content-security-policy")).toContain("form-action 'self'");
  expect(response.headers.get("content-security-policy")).toContain("script-src 'sha256-");
  expect(html).toContain('http-equiv="refresh"');
  expect(html).toContain(
    'content="0;url=https://application.example.test/callback?code=fixture&amp;state=fixture"',
  );
  expect(html).toContain(
    'href="https://application.example.test/callback?code=fixture&amp;state=fixture"',
  );
  expect(html).toContain("Continuing securely");
  expect(html).toContain("If you remain here, choose Continue.");
  expect(html).not.toMatch(/<script[^>]*src=/);
});

it("rejects unsafe navigation targets", () => {
  for (const value of [
    "javascript:alert(1)",
    "https://user:secret@example.test",
    "file:///tmp/test",
  ])
    expect(() => externalNavigation(value)).toThrow("Invalid trusted navigation");
});
