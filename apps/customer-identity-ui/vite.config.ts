import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite-plus";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { nitro } from "nitro/vite";

function styleVersion(): string {
  const hash = createHash("sha256");
  for (const root of [
    "src",
    "../../packages/identity-core-ui/src",
    "../../packages/customer-identity-console/src",
    "../../packages/auth360-ui-localization/src",
  ]) {
    const dir = fileURLToPath(new URL(root, import.meta.url));
    for (const file of readdirSync(dir, { recursive: true }).map(String).sort()) {
      if (/\.(css|tsx?|json)$/.test(file))
        hash.update(file).update(readFileSync(resolve(dir, file)));
    }
  }
  hash.update(readFileSync(fileURLToPath(new URL("../../pnpm-lock.yaml", import.meta.url))));
  return hash.digest("hex").slice(0, 16);
}
const cssAsset = `assets/customer-ui-${styleVersion()}.css`;
export default defineConfig({
  base:
    process.env.NODE_ENV === "production"
      ? "/__AUTH360_CUSTOMER_BASE__/"
      : (process.env.CUSTOMER_UI_BASE_PATH || "") + "/",
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: {
    rollupOptions: {
      output: {
        assetFileNames: (asset) =>
          asset.names?.some((name) => name.endsWith(".css"))
            ? cssAsset
            : "assets/[name]-[hash][extname]",
      },
    },
  },
  server: { host: "127.0.0.1", port: 3012, strictPort: true },
  plugins: process.env.VITEST
    ? [react()]
    : [
        tailwindcss(),
        tanstackStart(),
        nitro({ preset: "node-server", serveStatic: false }),
        react(),
      ],
  test: {
    name: "customer-ui",
    environment: "node",
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
  },
});
