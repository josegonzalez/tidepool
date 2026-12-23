// Signs in as the bootstrap admin through the sign-in page, chooses a new
// password in place of the temporary one, and saves the session for the
// other specs (playwright.config.mjs).
import { test as setup, expect } from "../fixtures.mjs";
import { adminPassword, adminState, temporaryPassword } from "../accounts.mjs";

// A retry finds the temporary password refused (401).
setup.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 401 \(Unauthorized\)$/] });

setup("sign in as the bootstrap admin", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password").fill(temporaryPassword);
  const answer = page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/login");
  await page.getByRole("button", { name: "Sign in" }).click();

  // A retry finds the password changed already.
  if ((await answer).status() === 401) {
    await page.getByLabel("Password").fill(adminPassword);
    await page.getByRole("button", { name: "Sign in" }).click();
  } else {
    await expect(page).toHaveURL(/\/account\/password$/);
    await expect(page.getByRole("heading", { name: "Choose a new password" })).toBeVisible();
    await page.getByLabel("New password", { exact: true }).fill(adminPassword);
    await page.getByLabel("New password again").fill(adminPassword);
    await page.getByRole("button", { name: "Save password" }).click();
  }
  await expect(page).toHaveURL(/\/$/);
  await page.context().storageState({ path: adminState() });
});
