import { defineConfig } from "vite-plus";

export default defineConfig({
  defaultPackage: "./apps/auth360-web-old",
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
      "apps/auth360-api-old/**",
      "apps/examples/**",
      "packages/api-client/openapi/**",
      "packages/auth360-platform-api-client/openapi.json",
      "packages/customer-identity-api-client/openapi.json",
      "packages/customer-identity-console/coverage.generated.md",
      "openspec/**",
      "docs/**",
      "**/routeTree.gen.ts",
      "**/*.d.ts",
      "pnpm-lock.yaml",
    ],
  },
  test: { projects: ["apps/auth360-ui", "apps/auth360-web-old", "apps/customer-identity-ui"] },
});
