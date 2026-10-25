import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, it } from "vite-plus/test";
import { AppearanceControls } from "@auth360/identity-core-ui/components/appearance-controls";
import { parseAppearance, palettes } from "@auth360/identity-core-ui/lib/theme";

it("keeps presentation independent of product contracts and server/session code", () => {
  const root = resolve(import.meta.dirname, "../../../../packages/identity-core-ui/src");
  for (const file of readdirSync(root, { recursive: true }).map(String)) {
    if (!/\.tsx?$/.test(file)) continue;
    const source = readFileSync(resolve(root, file), "utf8");
    expect(source).not.toMatch(
      /from\s+["'][^"']*(?:@\/|api-client|customer-identity|server\/|apps\/)/,
    );
  }
});

it("validates shared palettes without trusting stored HTML or unknown modes", () => {
  for (const palette of palettes)
    expect(parseAppearance(`dark.${palette}`)).toEqual({ mode: "dark", palette });
  for (const invalid of [
    "dark.evil",
    "dark.indigo.extra",
    "dark.indigo.",
    'dark.indigo" onload="x',
    undefined,
  ])
    expect(parseAppearance(invalid)).toEqual({ mode: "light", palette: "emerald" });
});

it("renders theme controls as native forms with host-owned context", () => {
  const html = renderToStaticMarkup(
    <AppearanceControls
      action="/preferences"
      appearance={{ mode: "dark", palette: "indigo" }}
      hidden={<input type="hidden" name="_csrf" value="test-context" />}
    />,
  );
  expect(html).toContain('action="/preferences"');
  expect(html).toContain('method="post"');
  expect(html).toContain('role="switch"');
  expect(html).toContain('aria-checked="true"');
  expect(html).toContain('value="light"');
  expect(html).toContain("<noscript>");
  expect(html).not.toContain("<script");
});
