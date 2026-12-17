// Signing in and out (#23): a page needs a session, a wrong password
// shows an error, and signing out ends the session.
import { test, expect } from "../fixtures.mjs";
import { adminPassword } from "../accounts.mjs";

// Start signed out, with a session of this test's own.
// The wrong password's page is answered with 401, which the browser
// notes in the console.
test.use({
  storageState: { cookies: [], origins: [] },
  expectedErrors: [/^Failed to load resource: the server responded with a status of 401 \(Unauthorized\)$/],
});

test("signing in and out", async ({ page }) => {
  await page.goto("/?from=test");
  await expect(page).toHaveURL(/\/login\?next=%2F%3Ffrom%3Dtest$/);
  await expect(page).toHaveTitle("Sign in · Tidepool");
  await expect(page.locator("header nav[aria-label=Main]")).toHaveCount(0);

  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill("not the password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText("That username and password don't match.");
  await expect(page.getByLabel("Username")).toHaveValue("admin");

  await page.getByLabel("Password").fill(adminPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  // Back where the visit started, with the account menu.
  await expect(page).toHaveURL(/\/\?from=test$/);
  const account = page.getByRole("button", { name: "admin" });
  await expect(account).toBeVisible();

  await account.click();
  await page.locator("#account-menu").getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
});
