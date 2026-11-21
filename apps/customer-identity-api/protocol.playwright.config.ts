import { defineConfig, devices } from "@playwright/test";
export default defineConfig({
  testDir: "./tests",
  testMatch: "protocol.spec.ts",
  outputDir: "./test-results/protocol",
  forbidOnly: Boolean(process.env.CI),
  reporter: "list",
  use: { javaScriptEnabled: false, trace: "off" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
