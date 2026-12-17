// Screenshots of the home page in both themes at desktop and phone sizes,
// of the slide-in menu and of the sign-in page, written to test-results/screenshots/ for
// reviewing a change (CI keeps them when a run fails).
import { test } from "../fixtures.mjs";

const sizes = {
  desktop: { width: 1280, height: 900 },
  phone: { width: 390, height: 844 },
};

for (const theme of ["light", "dark"]) {
  for (const [size, viewport] of Object.entries(sizes)) {
    test(`screenshot: home, ${theme}, ${size}`, async ({ page, context, baseURL, request }) => {
      // The entries of the PRD's activity sketch, recorded once per run
      // and owned by u-jose. Reading the feed as u-jose (the uitest
      // build's test viewer) shows them under "Mine", without the entries
      // other specs publish meanwhile.
      await request.post("/test/activity/seed");
      await context.addCookies([
        { name: "tidepool_theme", value: theme, url: baseURL },
        { name: "tidepool_test_viewer", value: "u-jose", url: baseURL },
      ]);
      await page.setViewportSize(viewport);
      await page.goto("/");
      await page.waitForFunction(() => window.Alpine !== undefined);
      await page.locator("#activity-list .feed-entry").first().waitFor();
      await page.screenshot({ path: `test-results/screenshots/home-${theme}-${size}.png`, fullPage: true });
      if (size === "phone") {
        await page.getByRole("button", { name: "Menu", exact: true }).click();
        await page.locator("#mobile-menu").waitFor();
        // Let the slide-in transition finish: Alpine removes its classes at
        // the end, and the menu is fully opaque and in place.
        await page.waitForFunction(() => {
          const drawer = document.querySelector(".drawer");
          const panel = document.querySelector(".drawer-panel");
          return (
            !drawer.classList.contains("drawer-enter") &&
            getComputedStyle(drawer).opacity === "1" &&
            getComputedStyle(panel).transform === "none"
          );
        });
        await page.screenshot({ path: `test-results/screenshots/menu-${theme}-${size}.png` });
      }
    });
  }
}

test.describe("signed out", () => {
  test.use({ storageState: { cookies: [], origins: [] } });
  for (const theme of ["light", "dark"]) {
    test(`screenshot: sign in, ${theme}, desktop`, async ({ page, context, baseURL }) => {
      await context.addCookies([{ name: "tidepool_theme", value: theme, url: baseURL }]);
      await page.goto("/login");
      await page.waitForFunction(() => window.Alpine !== undefined);
      await page.screenshot({ path: `test-results/screenshots/signin-${theme}-desktop.png` });
    });
  }
});
