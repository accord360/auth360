import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite-plus";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { nitro } from "nitro/vite";
// Tailwind's client/server transforms can produce different CSS content hashes.
// Use one source-derived version for the SSR URL and emitted client stylesheet.
function styleVersion(): string {
  const hash = createHash("sha256");
  for (const root of ["src", "../../packages/identity-core-ui/src"]) {
    const dir = fileURLToPath(new URL(root, import.meta.url));
    for (const file of readdirSync(dir, { recursive: true }).map(String).sort()) {
      if (/\.(css|tsx?|json)$/.test(file))
        hash.update(file).update(readFileSync(resolve(dir, file)));
    }
  }
  hash.update(readFileSync(fileURLToPath(new URL("../../pnpm-lock.yaml", import.meta.url))));
  return hash.digest("hex").slice(0, 16);
}
const cssAsset = `assets/platform-ui-${styleVersion()}.css`;
export default defineConfig({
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
  server: { host: "127.0.0.1", port: 3000, strictPort: true },
  plugins: process.env.VITEST
    ? [react()]
    : [tailwindcss(), tanstackStart(), nitro({ preset: "node-server" }), react()],
  test: {
    name: "platform-ui",
    environment: "node",
    include: ["src/**/*.test.{ts,tsx}"],
    restoreMocks: true,
  },
});
