// The page shell (#26): the layout loads, the theme switch persists, the
// slide-in menu works at a phone size, and every UI response carries the
// security headers.
import { test, expect } from "../fixtures.mjs";

const navLabels = ["Activity", "Servers", "Jobs", "Sessions", "Hosts", "Access", "Admin"];
const phone = { width: 390, height: 844 };

// expectTouchTarget checks a control is at least 44px by 44px (WCAG 2.5.5,
// ui-layout.md).
async function expectTouchTarget(locator) {
  const box = await locator.boundingBox();
  expect(box, "bounding box").not.toBeNull();
  expect(box.width, "width").toBeGreaterThanOrEqual(44);
  expect(box.height, "height").toBeGreaterThanOrEqual(44);
}

// waitForAlpine resolves once Alpine has started on the page.
async function waitForAlpine(page) {
  await page.waitForFunction(() => window.Alpine !== undefined && document.body._x_dataStack !== undefined);
}

test("the home page loads with the top bar, the server empty state and the feed", async ({ page }) => {
  await page.goto("/");
  await waitForAlpine(page);
  await expect(page).toHaveTitle("Activity · Tidepool");

  const nav = page.locator("header nav[aria-label=Main]");
  await expect(nav.getByRole("link")).toHaveText(navLabels);
  await expect(nav.getByRole("link", { name: "Activity" })).toHaveAttribute("aria-current", "page");
  await expect(page.locator("header").getByRole("link", { name: "+ New server" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Theme: Auto/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "Menu", exact: true })).toBeHidden();

  await expect(page.getByRole("heading", { level: 1, name: "My servers" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: "Activity" })).toBeVisible();
  await expect(page.locator("[data-empty=servers]")).toContainText("You have no servers");
  // The feed holds the entries other specs published (activity.spec.mjs).
  await expect(page.locator("#activity-list")).toBeAttached();
  await expect(page.getByRole("link", { name: "+ New server from a template" })).toBeVisible();

  // The account menu opens, and Escape closes it.
  // It shows the signed-in user and a way to sign out.
  const account = page.getByRole("button", { name: "admin" });
  await account.click();
  await expect(account).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator("#account-menu").getByRole("link", { name: "Account" })).toBeVisible();
  await expect(page.locator("#account-menu").getByRole("button", { name: "Sign out" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#account-menu")).toBeHidden();

  // Escape from inside the account menu puts focus back on its button.
  await account.click();
  await page.locator("#account-menu").getByRole("link", { name: "Account" }).focus();
  await page.keyboard.press("Escape");
  await expect(page.locator("#account-menu")).toBeHidden();
  await expect(account).toBeFocused();
});

test("the theme switch cycles and persists across reloads", async ({ page }) => {
  await page.goto("/");
  await waitForAlpine(page);
  const html = page.locator("html");
  await expect(html).not.toHaveAttribute("data-theme");

  await page.getByRole("button", { name: /^Theme: Auto/ }).click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await page.reload();
  await expect(html).toHaveAttribute("data-theme", "light");
  await waitForAlpine(page);

  await page.getByRole("button", { name: /^Theme: Light/ }).click();
  await expect(html).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(html).toHaveAttribute("data-theme", "dark");
  const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(bg).toBe("rgb(15, 17, 20)");
  await waitForAlpine(page);

  await page.getByRole("button", { name: /^Theme: Dark/ }).click();
  await expect(html).not.toHaveAttribute("data-theme");
  await page.reload();
  await expect(html).not.toHaveAttribute("data-theme");
});

test("the slide-in menu opens at a phone size", async ({ page }) => {
  await page.setViewportSize(phone);
  await page.goto("/");
  await waitForAlpine(page);

  await expect(page.locator("header nav[aria-label=Main]")).toBeHidden();
  await expect(page.locator("header").getByRole("link", { name: "+ New server" })).toBeVisible();
  const menuButton = page.getByRole("button", { name: "Menu", exact: true });
  await expect(menuButton).toBeVisible();
  await expectTouchTarget(menuButton);
  await expectTouchTarget(page.locator("header").getByRole("link", { name: "+ New server" }));

  await menuButton.click();
  const drawer = page.locator("#mobile-menu");
  await expect(drawer).toBeVisible();
  await expect(menuButton).toHaveAttribute("aria-expanded", "true");
  await expect(menuButton).toHaveAttribute("aria-controls", "mobile-menu");
  await expect(drawer.locator("nav").getByRole("link")).toHaveText(navLabels);
  await expect(drawer.getByRole("link", { name: "Activity" })).toBeFocused();
  for (const name of ["Auto", "Light", "Dark"]) {
    await expectTouchTarget(drawer.getByRole("button", { name }));
  }
  for (const link of await drawer.getByRole("link").all()) {
    await expectTouchTarget(link);
  }

  // The theme switch in the menu.
  await drawer.getByRole("button", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(drawer.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");

  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(menuButton).toBeFocused();

  // The scrim closes it too.
  await menuButton.click();
  await expect(drawer).toBeVisible();
  await page.mouse.click(10, 400);
  await expect(drawer).toBeHidden();

  // The menu button stays above the menu and closes it, and tabbing out
  // of the menu closes it.
  await menuButton.click();
  await expect(drawer).toBeVisible();
  await menuButton.click();
  await expect(drawer).toBeHidden();
  await menuButton.click();
  await expect(drawer.getByRole("link", { name: "Activity" })).toBeFocused();
  await drawer.getByRole("button", { name: "Dark" }).focus();
  await page.keyboard.press("Tab");
  await expect(drawer).toBeHidden();

  // Widening the window past the phone layout closes the menu, and it
  // stays closed when the window narrows again.
  await menuButton.click();
  await expect(drawer).toBeVisible();
  await page.setViewportSize({ width: 1280, height: 900 });
  // The button is hidden at this width, so find it by its class.
  await expect(page.locator("button.menu-btn")).toHaveAttribute("aria-expanded", "false");
  await page.setViewportSize(phone);
  await expect(drawer).toBeHidden();

  // The server cards are a sideways strip.
  const grid = page.locator(".server-grid");
  expect(await grid.evaluate((el) => getComputedStyle(el).overflowX)).toBe("auto");
});

test("UI responses carry the security headers", async ({ page, request }) => {
  const resp = await page.goto("/");
  const csp = resp.headers()["content-security-policy"];
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).not.toContain("unsafe-inline");
  expect(csp).not.toContain("unsafe-eval");
  expect(resp.headers()["x-frame-options"]).toBe("DENY");
  expect(resp.headers()["referrer-policy"]).toBe("same-origin");
  expect(resp.headers()["x-content-type-options"]).toBe("nosniff");

  // A hashed static file is cached for good and has the headers too.
  const css = await page.locator("link[rel=stylesheet]").getAttribute("href");
  expect(css).toMatch(/^\/static\/css\/app\.[0-9a-f]{12}\.css$/);
  const asset = await request.get(css);
  expect(asset.status()).toBe(200);
  expect(asset.headers()["cache-control"]).toBe("public, max-age=31536000, immutable");
  expect(asset.headers()["content-security-policy"]).toBe(csp);
  expect(asset.headers()["x-content-type-options"]).toBe("nosniff");

  // The API's health check still answers beside the UI.
  const health = await request.get("/healthz");
  expect(health.status()).toBe(200);
});
