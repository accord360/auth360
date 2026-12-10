import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import english from "../../../../packages/auth360-ui-localization/src/en.json";
import { translateKnown } from "@auth360/ui-localization";
import { Button } from "../components/ui/button";

const root = fileURLToPath(new URL("../../../../", import.meta.url));
const sourceRoots = [
  "apps/auth360-ui/src",
  "apps/customer-identity-ui/src",
  "packages/customer-identity-console/src",
  "packages/auth360-ui-localization/src",
  "packages/identity-core-ui/src",
];
const sources = sourceRoots.flatMap((directory) =>
  readdirSync(resolve(root, directory), { recursive: true })
    .map(String)
    .filter((file) => /\.tsx?$/.test(file) && !/\.test\.|\.gen\./.test(file))
    .map((file) => {
      const path = resolve(root, directory, file);
      return ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
    }),
);
function stylingContext(node: ts.Node, source: ts.SourceFile): boolean {
  for (let parent = node.parent; parent; parent = parent.parent) {
    if (ts.isJsxAttribute(parent) && parent.name.getText(source) === "className") return true;
    if (ts.isPropertyAssignment(parent) && parent.name.getText(source) === "className") return true;
    if (
      ts.isCallExpression(parent) &&
      ["cn", "cva", "clsx", "twMerge"].includes(parent.expression.getText(source))
    )
      return true;
    if (ts.isFunctionLike(parent)) break;
  }
  return false;
}
it("keeps literal message references valid and translation calls out of styling", () => {
  const missing: string[] = [],
    styling: string[] = [];
  for (const source of sources) {
    function visit(node: ts.Node) {
      if (
        ts.isCallExpression(node) &&
        ["msg", "messageRef"].includes(node.expression.getText(source))
      ) {
        const key = node.arguments[0];
        if (key && ts.isStringLiteral(key) && !Object.hasOwn(english, key.text))
          missing.push(`${source.fileName}: ${key.text}`);
        if (stylingContext(node, source)) styling.push(source.fileName);
      }
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  expect(missing).toEqual([]);
  expect(styling).toEqual([]);
});
it("excludes verified class strings and protocol templates without pruning unreferenced UI text", () => {
  const classes = new Set<string>();
  for (const source of sources) {
    function visit(node: ts.Node) {
      if (
        (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
        /\s/.test(node.text) &&
        stylingContext(node, source)
      )
        classes.add(node.text);
      ts.forEachChild(node, visit);
    }
    visit(source);
  }
  expect(Object.entries(english).filter(([, value]) => classes.has(value))).toEqual([]);
  expect(
    Object.values(english).filter((value) =>
      /^(?:default-src |frame-ancestors |<html\b|Bearer \{v\d\}$)|; Path=/.test(value),
    ),
  ).toEqual([]);
  // These controls use source-string lookup, so unused-key pruning would be unsafe.
  expect(translateKnown("Copy", "en-XA")).toBe("⟦Cöpy⟧");
  expect(translateKnown("Skip to content", "en-XA")).toBe("⟦Skïp tö cöntënt⟧");
});
it("retains literal button styles for every variant and size", () => {
  for (const variant of [
    "default",
    "destructive",
    "outline",
    "secondary",
    "ghost",
    "link",
  ] as const) {
    for (const size of [
      "default",
      "xs",
      "sm",
      "lg",
      "icon",
      "icon-xs",
      "icon-sm",
      "icon-lg",
    ] as const) {
      const html = renderToStaticMarkup(
        <Button variant={variant} size={size}>
          Continue
        </Button>,
      );
      expect(html).toContain(`data-variant="${variant}"`);
      expect(html).toContain(`data-size="${size}"`);
      expect(html).toContain("inline-flex");
      expect(html).not.toContain("Message unavailable");
      expect(html).not.toContain("⟦");
    }
  }
});
