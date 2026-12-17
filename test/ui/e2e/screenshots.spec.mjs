// Screenshots of the home page in both themes at desktop and phone sizes,
// of the slide-in menu, the account and admin pages and the sign-in page, written to
// test-results/screenshots/ for reviewing a change (CI keeps them when a
// run fails).
import { test } from "../join.mjs";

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

// The account pages: profile, keys and password as the admin, whose
// profile and keys other specs leave alone, and tokens as a new member
// with one token, just made, so the page is the same on every run.
for (const theme of ["light", "dark"]) {
  for (const [size, viewport] of Object.entries(sizes)) {
    test(`screenshot: account, ${theme}, ${size}`, async ({ page, context, baseURL, join }) => {
      await context.addCookies([{ name: "tidepool_theme", value: theme, url: baseURL }]);
      await page.setViewportSize(viewport);
      for (const [name, path] of [["profile", "/account"], ["keys", "/account/keys"], ["password", "/account/password"]]) {
        await page.goto(path);
        await page.waitForFunction(() => window.Alpine !== undefined);
        await page.screenshot({ path: `test-results/screenshots/account-${name}-${theme}-${size}.png`, fullPage: true });
      }
      const member = await join({ viewport, theme });
      await member.page.goto("/account/tokens");
      await member.page.getByLabel("Name").fill("laptop CLI");
      await member.page.getByLabel(/^vm_control/).check();
      await member.page.getByLabel("Expires in").fill("30");
      await member.page.getByLabel("Servers").fill("brave-otter");
      await member.page.getByRole("button", { name: "Create token" }).click();
      await member.page.locator("#new-token-value").waitFor();
      await member.page.screenshot({ path: `test-results/screenshots/account-tokens-${theme}-${size}.png`, fullPage: true });
    });
  }
}

// The admin pages: the users list, the admin's own user page, the
// permission sets, a set's editor and the audit log, and on phones the
// sidebar's menu open.
for (const theme of ["light", "dark"]) {
  for (const [size, viewport] of Object.entries(sizes)) {
    test(`screenshot: admin, ${theme}, ${size}`, async ({ page, context, baseURL, request }) => {
      await context.addCookies([{ name: "tidepool_theme", value: theme, url: baseURL }]);
      await page.setViewportSize(viewport);
      const me = await (await request.get("/api/me")).json();
      const sets = (await (await request.get("/api/admin/permission-sets")).json()).items;
      const coOwner = sets.find((s) => s.name === "co-owner");
      for (const [name, path] of [
        ["users", "/admin/users"],
        ["user", "/admin/users/" + me.id],
        ["sets", "/admin/permission-sets"],
        ["set", "/admin/permission-sets/" + coOwner.id],
        ["audit", "/admin/audit?q=action%3Agroup.*"],
      ]) {
        await page.goto(path);
        await page.waitForFunction(() => window.Alpine !== undefined);
        await page.screenshot({ path: `test-results/screenshots/admin-${name}-${theme}-${size}.png`, fullPage: true });
      }
      if (size === "phone") {
        await page.getByRole("button", { name: /Admin\s*Audit log/ }).click();
        await page.getByRole("navigation", { name: "Admin" }).waitFor();
        await page.screenshot({ path: `test-results/screenshots/admin-menu-${theme}-${size}.png` });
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
