// The account pages (#27): profile, SSH keys, API tokens and password.
// Each test joins as a new developer (join.mjs), so tests that change an
// account never touch the admin's or each other's.
import { test, expect, memberPassword, publicKey } from "../join.mjs";

test("the account menu leads to the profile, which saves", async ({ join }) => {
  const { page, username, allowStatus } = await join();
  allowStatus(400);
  await page.getByRole("button", { name: username }).click();
  await page.locator("#account-menu").getByRole("link", { name: "Account" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page).toHaveTitle("Profile · Tidepool");
  const tabs = page.getByRole("navigation", { name: "Account" });
  await expect(tabs.getByRole("link")).toHaveText(["Profile", "SSH keys", "API tokens", "Home files", "Secrets", "Dotfiles", "Password"]);
  await expect(tabs.getByRole("link", { name: "Profile" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("Developer", { exact: true })).toBeVisible();

  await page.getByLabel("Email").fill("not-an-address@");
  // The browser checks the email field first; skip that to see the
  // server's message.
  await page.locator('form[action="/account"]').evaluate((form) => form.setAttribute("novalidate", ""));
  await page.getByRole("button", { name: "Save profile" }).click();
  await expect(page.getByRole("alert")).toHaveText("The email must be a plain email address such as vera@example.com.");

  await page.getByLabel("Display name").fill("Dana Developer");
  await page.getByLabel("Email").fill("dana@example.com");
  // The login shell (#214): the default until one is chosen.
  await expect(page.getByLabel("Login shell")).toHaveValue("");
  await page.getByLabel("Login shell").selectOption("zsh");
  await page.getByRole("button", { name: "Save profile" }).click();
  await expect(page.getByRole("status")).toHaveText("Your profile is saved.");
  await expect(page.getByRole("button", { name: "Dana Developer" })).toBeVisible();
  await page.reload();
  await expect(page.getByLabel("Email")).toHaveValue("dana@example.com");
  await expect(page.getByLabel("Login shell")).toHaveValue("zsh");
});

test("SSH keys are added with their fingerprint and deleted", async ({ join }) => {
  const { page, allowStatus } = await join();
  allowStatus(400, 409);
  await page.goto("/account/keys");
  await expect(page.getByText("You have no SSH keys")).toBeVisible();

  await page.getByLabel("Public key").fill("ssh-dss AAAA not really");
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page.getByRole("alert")).toHaveText(/^The key must be one SSH public key/);
  await expect(page.getByRole("alert")).toBeFocused();
  await expect(page.getByLabel("Public key")).toHaveValue("ssh-dss AAAA not really");

  const key = publicKey("dana@laptop");
  await page.getByLabel("Public key").fill(key);
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page.getByRole("status")).toHaveText(/^Added the key SHA256:/);
  await expect(page.getByRole("status")).toBeFocused();
  const row = page.getByRole("row", { name: /dana@laptop/ });
  await expect(row).toContainText("Ed25519");
  await expect(row).toContainText(/SHA256:[A-Za-z0-9+/]{43}/);
  await expect(page.getByLabel("Public key")).toHaveValue("");
  await expect(page.locator("[data-count]")).toHaveText("1 of 100");

  // The same key again is refused.
  await page.getByLabel("Public key").fill(key);
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page.getByRole("alert")).toHaveText(/^That key is already registered/);

  page.once("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Delete the key dana@laptop" }).click();
  await expect(page.getByRole("status")).toHaveText("The key is deleted.");
  await expect(page.getByText("You have no SSH keys")).toBeVisible();
});

test("an answer that isn't the page leaves the panel and says so", async ({ join }) => {
  const { page, allowStatus } = await join();
  allowStatus(403, 413);
  await page.goto("/account/keys");

  // A key far over the limit: the server answers with the page and its
  // message, and the panel stays.
  await page.getByLabel("Public key").evaluate((el) => el.removeAttribute("maxlength"));
  await page.getByLabel("Public key").fill("ssh-ed25519 " + "A".repeat(40000));
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page.getByRole("alert")).toHaveText("The form is too large.");
  await expect(page.getByRole("heading", { name: "Add an SSH key" })).toBeVisible();

  // A refusal from the middleware (JSON, not the page).
  await page.route("**/account/keys", (route) =>
    route.fulfill({ status: 403, contentType: "application/json", body: '{"error":{"code":"cross_origin"}}' }),
  );
  await page.getByLabel("Public key").fill(publicKey("x"));
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page.getByRole("alert")).toHaveText("The server refused this (403). Reload the page and try again.");
  await expect(page.getByRole("heading", { name: "Add an SSH key" })).toBeVisible();
});

test("a form sent after the session ends goes to sign in and back", async ({ join }) => {
  const { page, context, username, allowStatus } = await join();
  allowStatus(401);
  await page.goto("/account/keys");
  await context.clearCookies();
  await page.getByLabel("Public key").fill(publicKey("late"));
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page).toHaveURL(/\/login\?next=%2Faccount%2Fkeys$/);
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(memberPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/account\/keys$/);
});

test("API tokens are shown once, listed and revoked", async ({ join, request }) => {
  const { page, allowStatus } = await join();
  allowStatus(400);
  await page.goto("/account/tokens");
  await expect(page.getByText("You have no API tokens")).toBeVisible();
  // A developer can't have an admin token.
  await expect(page.getByLabel(/^read/)).toBeChecked();
  await expect(page.getByLabel(/^vm_control/)).toBeVisible();
  await expect(page.getByLabel(/^admin/)).toHaveCount(0);

  await page.getByLabel("Name").fill("deploy script");
  await page.getByLabel(/^vm_control/).check();
  await page.getByLabel("Expires in").fill("400");
  await page.locator('form[action="/account/tokens"]').evaluate((form) => form.setAttribute("novalidate", ""));
  await page.getByRole("button", { name: "Create token" }).click();
  await expect(page.getByRole("alert")).toHaveText("The expiry must be a whole number of days from 1 to 365.");
  await expect(page.getByLabel("Name")).toHaveValue("deploy script");
  await expect(page.getByLabel(/^vm_control/)).toBeChecked();

  await page.getByLabel("Expires in").fill("30");
  await page.getByLabel("Servers").fill("brave-otter calm-heron");
  await page.getByRole("button", { name: "Create token" }).click();
  await expect(page.getByRole("status")).toHaveText("Made the token deploy script.");
  const value = page.locator("#new-token-value");
  await expect(value).toHaveText(/^tp_[0-9a-f]{48}$/);
  const token = await value.textContent();

  // The value works as a bearer token.
  const me = await request.get("/api/me", { headers: { Authorization: `Bearer ${token}` } });
  expect(me.status()).toBe(200);

  const row = page.getByRole("row", { name: /deploy script/ });
  await expect(row).toContainText(token.slice(0, 11) + "…");
  await expect(row).toContainText("vm_control");
  await expect(row).toContainText("brave-otter, calm-heron");
  await expect(row).toContainText("never");

  // Leaving the page takes the value with it, and coming back doesn't
  // bring it back.
  await page.goto("/account");
  await page.goBack();
  await expect(page.getByRole("row", { name: /deploy script/ })).toContainText("just now");
  await expect(page.locator("#new-token-value")).toHaveCount(0);

  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Revoke the token deploy script" }).click();
  await expect(page.getByRole("status")).toHaveText(/^The token is revoked/);
  await expect(page.getByText("You have no API tokens")).toBeVisible();
  const after = await request.get("/api/me", { headers: { Authorization: `Bearer ${token}` } });
  expect(after.status()).toBe(401);
});

test("admins are offered the admin scope, which can't be limited to servers", async ({ page }) => {
  await page.goto("/account/tokens");
  await page.waitForFunction(() => window.Alpine !== undefined);
  const servers = page.getByLabel("Servers");
  await expect(servers).toBeEnabled();
  await page.getByLabel(/^admin/).check();
  await expect(servers).toBeDisabled();
  await page.getByLabel(/^read/).check();
  await expect(servers).toBeEnabled();
});

test("the password tab changes the password", async ({ join }) => {
  const { page } = await join();
  await page.goto("/account");
  await page.getByRole("navigation", { name: "Account" }).getByRole("link", { name: "Password" }).click();
  await expect(page).toHaveURL(/\/account\/password$/);
  await page.getByLabel("Current password").fill(memberPassword);
  await page.getByLabel("New password", { exact: true }).fill("a brand new password");
  await page.getByLabel("New password again").fill("a brand new password");
  await page.getByRole("button", { name: "Save password" }).click();
  await expect(page.getByRole("status")).toHaveText("Your password is changed. Your other sessions have ended.");
});

test("on a phone, the tabs scroll and a table row is a card", async ({ join }) => {
  const { page } = await join({ viewport: { width: 390, height: 844 } });
  await page.goto("/account/keys");
  await page.getByLabel("Public key").fill(publicKey("phone"));
  await page.getByRole("button", { name: "Add key" }).click();
  await expect(page.getByRole("status")).toBeVisible();
  await expect(page.locator(".rows-table thead")).toBeHidden();
  // The table keeps its structure for screen readers.
  await expect(page.getByRole("row", { name: /phone/ }).getByRole("cell")).toHaveCount(5);
  const del = page.getByRole("button", { name: "Delete the key phone" });
  const box = await del.boundingBox();
  expect(box.height).toBeGreaterThanOrEqual(44);
  // Nothing on the page is wider than the screen.
  const wide = await page.evaluate(() => document.documentElement.scrollWidth);
  expect(wide).toBeLessThanOrEqual(390);
  await expect(page.getByRole("navigation", { name: "Account" }).getByRole("link", { name: "SSH keys" })).toBeVisible();
});
