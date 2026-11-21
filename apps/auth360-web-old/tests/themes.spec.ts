import { expect, test } from "./security-fixture";
import { verifyLayoutAndContrast } from "./visual-helpers";

test("production themes preserve pre-paint preferences, keyboard focus, contrast and responsive layout", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.addInitScript(() => {
    localStorage.setItem("auth360-theme", "dark");
    localStorage.setItem("auth360-palette", "indigo");
  });
  await page.goto("/");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("html")).toHaveAttribute("data-palette", "indigo");
  for (const width of [375, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const mode of ["dark", "light"]) {
      const switchTo = page.getByRole("button", {
        name: mode === "dark" ? "Use Dark Mode" : "Use Light Mode",
        exact: true,
      });
      if (await switchTo.count()) await switchTo.click();
      for (let index = 0; index < 4; index++) {
        await verifyLayoutAndContrast(page);
        await page.getByRole("button", { name: /^Palette:/ }).click();
      }
    }
  }
  await page.keyboard.press("Tab");
  expect(
    await page.evaluate(() => {
      const element = document.activeElement;
      if (!(element instanceof HTMLElement)) return false;
      const style = getComputedStyle(element);
      return (
        element.matches(":focus-visible") &&
        ((style.outlineStyle !== "none" && parseFloat(style.outlineWidth) > 0) ||
          style.boxShadow !== "none")
      );
    }),
  ).toBe(true);
  expect(errors).toEqual([]);
});
