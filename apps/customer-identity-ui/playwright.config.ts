import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./tests",
  workers: 1,
  fullyParallel: false,
  timeout: 45000,
  use: { baseURL: process.env.CUSTOMER_UI_TEST_ORIGIN, headless: true },
  reporter: "list",
});
