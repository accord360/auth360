import { expect, test as base } from "@playwright/test";
import { writeFile } from "node:fs/promises";

export const test = base.extend<{ secretGuard: void }>({
  secretGuard: [
    async ({ page, baseURL }, use, testInfo) => {
      const canaries: string[] = JSON.parse(process.env.AUTH360_E2E_SECRET_CANARIES ?? "[]");
      const leaks: string[] = [];
      const hydrationErrors: string[] = [];
      page.on("console", (message) => {
        if (
          message.type() === "error" &&
          /hydration|hydrated|didn't match|does not match.*server/i.test(message.text())
        )
          hydrationErrors.push("Hydration mismatch reported by React");
      });
      const pending: Promise<void>[] = [];
      const paths = new Set<string>();
      page.on("response", (response) => {
        if (new URL(response.url()).origin !== new URL(baseURL!).origin) return;
        if (response.request().isNavigationRequest())
          paths.add(new URL(response.url()).pathname.replace(/\/$/, "") || "/");
        pending.push(
          (async () => {
            try {
              const body = await response.text();
              if (canaries.some((value) => body.includes(value))) leaks.push("UI response body");
            } catch {
              // Navigation can intentionally cancel a response before its body arrives.
            }
          })(),
        );
      });
      await use();
      await Promise.all(pending);
      await writeFile(testInfo.outputPath("visited-routes.json"), JSON.stringify([...paths]));
      if (
        testInfo.status === testInfo.expectedStatus &&
        !page.isClosed() &&
        new URL(page.url()).origin === new URL(baseURL!).origin
      ) {
        const browserState = await page.evaluate(async () => {
          const values = [document.documentElement.outerHTML];
          for (const storage of [localStorage, sessionStorage]) {
            for (let index = 0; index < storage.length; index++) {
              values.push(storage.getItem(storage.key(index)!) ?? "");
            }
          }
          for (const name of await caches.keys()) {
            const cache = await caches.open(name);
            for (const request of await cache.keys()) {
              const response = await cache.match(request);
              if (response) values.push(await response.text());
            }
          }
          return values;
        });
        if (canaries.some((value) => browserState.some((body) => body.includes(value)))) {
          leaks.push("DOM or browser storage/cache");
        }
      }
      // Report only the surface: assertion output must never disclose a canary.
      expect(leaks).toEqual([]);
      expect(hydrationErrors).toEqual([]);
    },
    { auto: true },
  ],
});

export { expect } from "@playwright/test";
