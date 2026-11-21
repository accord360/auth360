import { expect, type Page } from "@playwright/test";

export async function verifyThemeMatrix(page: Page) {
  for (const width of [375, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    const sidebarToggle = page.getByRole("button", { name: "Toggle Navigation", exact: true });
    const mobileSidebar = width < 768 && (await sidebarToggle.count()) > 0;
    if (mobileSidebar) await sidebarToggle.click();
    await expect(page.getByRole("button", { name: /^Palette:/ })).toBeVisible();
    for (const mode of ["dark", "light"]) {
      const toggle = page.getByRole("button", {
        name: mode === "dark" ? "Use Dark Mode" : "Use Light Mode",
        exact: true,
      });
      if (await toggle.count()) await toggle.click();
      for (let palette = 0; palette < 4; palette++) {
        await verifyLayoutAndContrast(page);
        await page.getByRole("button", { name: /^Palette:/ }).click();
      }
    }
    if (mobileSidebar) await page.keyboard.press("Escape");
  }
  await page.setViewportSize({ width: 1280, height: 900 });
}

export async function verifyLayoutAndContrast(page: Page) {
  await page.evaluate(() =>
    Promise.all(
      document.getAnimations().map((animation) => animation.finished.catch(() => undefined)),
    ),
  );
  const result = await page.evaluate(() => {
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 1;
    const context = canvas.getContext("2d")!;
    const rgba = (color: string) => {
      context.clearRect(0, 0, 1, 1);
      context.fillStyle = color;
      context.fillRect(0, 0, 1, 1);
      return [...context.getImageData(0, 0, 1, 1).data];
    };
    const blend = (color: number[], background: number[]) =>
      color
        .slice(0, 3)
        .map((value, index) => (value * color[3]) / 255 + background[index] * (1 - color[3] / 255));
    const background = (element: Element | null): number[] => {
      if (!element) return [255, 255, 255];
      const color = rgba(getComputedStyle(element).backgroundColor);
      return color[3] === 255 ? color.slice(0, 3) : blend(color, background(element.parentElement));
    };
    const luminance = (color: number[]) =>
      color
        .slice(0, 3)
        .map((value) => {
          const channel = value / 255;
          return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
        })
        .reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
    const ratio = (foreground: number[], bg: number[]) => {
      const a = luminance(foreground),
        b = luminance(bg);
      return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    };
    const pairs = [
      ["--text", "--surface"],
      ["--text-muted", "--surface"],
      ["--text-muted", "--bg"],
      ["--accent", "--surface"],
      ["--text", "--surface-muted"],
      ["--surface", "--accent"],
      ["--destructive-foreground", "--destructive"],
      ["--danger", "--surface"],
      ["--warning", "--surface"],
      ["--success", "--surface"],
    ];
    const failures: string[] = [];
    if (Math.abs(ratio([0, 0, 0], [255, 255, 255]) - 21) > 0.001) {
      failures.push("Contrast calculation failed its black/white reference.");
    }
    const probe = document.createElement("span");
    probe.style.position = "fixed";
    probe.style.left = "-10000px";
    document.body.append(probe);
    for (const [fg, bg] of pairs) {
      probe.style.color = `var(${fg})`;
      probe.style.backgroundColor = `var(${bg})`;
      const style = getComputedStyle(probe);
      const value = ratio(rgba(style.color), rgba(style.backgroundColor));
      if (!Number.isFinite(value) || value < 4.5)
        failures.push(`${fg} on ${bg}: ${value.toFixed(2)}`);
    }
    probe.remove();
    for (const element of document.querySelectorAll<HTMLElement>('[data-slot="button"]')) {
      if (
        !element.innerText.trim() ||
        element.matches(":disabled") ||
        element.getBoundingClientRect().width === 0
      )
        continue;
      const style = getComputedStyle(element),
        bg = background(element);
      const value = ratio(blend(rgba(style.color), bg), bg);
      if (!Number.isFinite(value) || value < 4.5)
        failures.push(`Button ${element.innerText.trim().slice(0, 30)}: ${value.toFixed(2)}`);
    }
    return {
      failures,
      width: document.documentElement.clientWidth,
      contentWidth: document.documentElement.scrollWidth,
    };
  });
  expect(result.failures).toEqual([]);
  expect(result.contentWidth).toBeLessThanOrEqual(result.width + 1);
}
