import { defineConfig, devices } from "@playwright/test";

const baseURL = process.env.WEB_TEST_URL ?? "http://127.0.0.1:3005";

export default defineConfig({
  testDir: "./tests",
  outputDir: `./test-results/${process.env.WEB_TEST_MODE ?? "management"}${process.env.WEB_TEST_API_UNAVAILABLE === "true" ? "-unavailable" : ""}`,
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: "list",
  use: {
    baseURL,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "node .output/server/index.mjs",
    url: `${baseURL}/health`,
    reuseExistingServer: false,
    env: {
      HOST: "127.0.0.1",
      PORT: new URL(baseURL).port || "3005",
      ENVIRONMENT: "local",
      AUTH360_PUBLIC_UI_ORIGIN: baseURL,
    },
  },
});
