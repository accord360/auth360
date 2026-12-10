import { defineConfig } from "vite-plus";

export default defineConfig({
  defaultPackage: "./apps/auth360-ui",
  lint: {
    options: { typeAware: true, typeCheck: true },
    ignorePatterns: ["**/routeTree.gen.ts", "**/*.d.ts"],
  },
  fmt: {
    ignorePatterns: [
      ".agents/**",
      ".github/**",
      "infra/kubernetes/base/resources.json",
      "AGENTS.md",
      "README.md",
      "Cargo.toml",
      "docker-compose.yml",
      "apps/examples/**",
      "packages/api-client/openapi/**",
      "packages/auth360-platform-api-client/openapi.json",
      "packages/customer-identity/customer-identity-api-client/openapi.json",
      "packages/customer-identity-console/coverage.generated.md",
      "openspec/**",
      "docs/**",
      "**/routeTree.gen.ts",
      "**/*.d.ts",
      "pnpm-lock.yaml",
    ],
  },
  test: { projects: ["apps/auth360-ui", "apps/customer-identity-ui"] },
});
