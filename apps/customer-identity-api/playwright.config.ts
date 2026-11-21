import { defineConfig, devices } from "@playwright/test";

// The Python fixture runner starts and cleans up the independent API/database.
export default defineConfig({
  testDir: "./tests",
  testMatch: "docs.spec.ts",
  outputDir: "./test-results",
  forbidOnly: Boolean(process.env.CI),
  reporter: "list",
  use: {
    baseURL: process.env.CUSTOMER_DOCS_TEST_URL,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
