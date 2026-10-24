import { defineConfig } from "vite-plus";

export default defineConfig({
  defaultPackage: "./apps/auth360-web",
  lint: {
    options: { typeAware: true, typeCheck: true },
    ignorePatterns: ["**/routeTree.gen.ts", "**/*.d.ts"],
  },
  fmt: {
    ignorePatterns: [
      ".agents/**",
      ".github/**",
      "AGENTS.md",
      "README.md",
      "Cargo.toml",
      "docker-compose.yml",
      "apps/auth360-api/**",
      "apps/examples/**",
      "packages/api-client/openapi/**",
      "openspec/**",
      "docs/**",
      "**/routeTree.gen.ts",
      "**/*.d.ts",
      "pnpm-lock.yaml",
    ],
  },
  test: { projects: ["apps/auth360-web", "apps/customer-identity-ui"] },
});
