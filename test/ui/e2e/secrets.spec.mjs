// Secrets (#68): an admin's secret stores, a user's own secret refs on
// the account page, and a home file that holds one. No page takes or
// shows a secret's value. Screenshots go to test-results/screenshots/.
import { test, expect, attempt } from "../fixtures.mjs";

// Deleting a store that refs name answers 409.
test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 409 /] });

test("a secret store, a secret ref and a home file that holds it", async ({ page }) => {
  const store = attempt("e2e-vault");
  const name = attempt("e2e-npm");
  await page.goto("/admin/secret-stores");
  await expect(page).toHaveTitle("Secret stores · Tidepool");
  await page.getByLabel("Name", { exact: true }).fill(store);
  await page.getByLabel("Type", { exact: true }).selectOption("vault");
  await page.getByLabel("Audience", { exact: true }).fill("vault");
  await page.getByLabel("Address", { exact: true }).fill("https://vault.example.com");
  await page.getByLabel("Role", { exact: true }).fill("tidepool");
  await page.getByLabel("Users may point their own secret refs at this store").check();
  await page.screenshot({ path: "test-results/screenshots/admin-secret-stores-light-desktop.png", fullPage: true });
  await page.getByRole("button", { name: "Add secret store" }).click();
  await expect(page).toHaveURL(/\/admin\/secret-stores\/[A-Z0-9]+\?saved=created$/);
  await expect(page.getByRole("status")).toContainText("The secret store is made.");
  await expect(page.locator("[data-store-type]")).toHaveText("vault");
  await expect(page.getByLabel("Auth mount")).toBeVisible();
  await expect(page.getByLabel("Region")).toHaveCount(0);
  const storePage = new URL(page.url()).pathname;
  await page.screenshot({ path: "test-results/screenshots/admin-secret-store-light-desktop.png", fullPage: true });

  // The user's own ref names the store, a path and a variable.
  await page.goto("/account");
  await page.getByRole("navigation", { name: "Account" }).getByRole("link", { name: "Secrets" }).click();
  await expect(page).toHaveURL(/\/account\/secrets$/);
  await expect(page).toHaveTitle("Secrets · Tidepool");
  const add = page.getByRole("region", { name: "Add a secret ref" });
  await add.getByLabel("Name", { exact: true }).fill(name);
  await add.getByLabel("Store", { exact: true }).selectOption(store);
  await add.getByLabel("Path", { exact: true }).fill("secret/data/users/{{user.username}}/npm");
  await add.getByLabel("Key", { exact: true }).fill("token");
  await expect(add.getByLabel("Path", { exact: true })).toHaveValue("secret/data/users/{{user.username}}/npm");
  await add.getByRole("button", { name: "Add secret ref" }).click();
  await expect(page.getByRole("status")).toContainText("The secret ref is added.");
  const ref = page.locator(`.home-file[data-ref="${name}"]`);
  await expect(ref).toContainText("for home files");
  await page.screenshot({ path: "test-results/screenshots/account-secrets-light-desktop.png", fullPage: true });

  // A store that refs name isn't deleted.
  await page.goto(storePage);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete secret store" }).click();
  await expect(page.getByRole("alert")).toContainText("used by the secret refs of 1 user.");

  // A home file holds the secret instead of content.
  await page.goto("/account/home");
  await page.getByLabel("Path", { exact: true }).fill(`.${name}`);
  await page.getByLabel("From a secret", { exact: true }).selectOption(name);
  await page.getByRole("button", { name: "Add file" }).click();
  await expect(page.getByRole("status")).toHaveText("The home file is added.");
  const file = page.locator(`.home-file[data-file=".${name}"]`);
  await expect(file.locator("[data-secret]")).toHaveText(`secret ${name}`);

  // Cleaning up: the file, then the ref, then the store.
  await file.locator("summary").click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: `Delete the home file .${name}` }).click();
  await expect(page.getByRole("status")).toHaveText("The home file is deleted.");
  await page.goto("/account/secrets");
  await ref.locator("summary").click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: `Delete the secret ref ${name}` }).click();
  await expect(page.getByRole("status")).toContainText("The secret ref is deleted.");
  await page.goto(storePage);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete secret store" }).click();
  await expect(page).toHaveURL(/\/admin\/secret-stores\?deleted=1$/);
  await expect(page.getByRole("link", { name: store, exact: true })).toHaveCount(0);
});

// A store with a stored credential (#240) is marked, and its credential
// is replaced and removed from its page, never shown.
test("a secret store with a stored credential", async ({ page }) => {
  const store = attempt("e2e-legacy");
  await page.goto("/admin/secret-stores");
  await page.getByLabel("Name", { exact: true }).fill(store);
  await page.getByLabel("Type", { exact: true }).selectOption("vault");
  await page.getByLabel("Address", { exact: true }).fill("https://vault.example.com");
  await page.getByLabel("A stored credential").check();
  await page.locator("#cred_vault_role_id").fill("e2e-role");
  await page.locator("#cred_vault_secret_id").fill("e2e-s3cret-id");
  await page.screenshot({ path: "test-results/screenshots/admin-secret-stores-credential-light-desktop.png", fullPage: true });
  await page.getByRole("button", { name: "Add secret store" }).click();
  await expect(page).toHaveURL(/\/admin\/secret-stores\/[A-Z0-9]+\?saved=created$/);
  const card = page.locator("[data-credential]");
  await expect(card.locator("[data-stored-credential]")).toHaveText("stored credential");
  await expect(card).toContainText("by admin");
  await expect(page.locator("body")).not.toContainText("e2e-s3cret-id");
  const storePage = new URL(page.url()).pathname;
  await page.screenshot({ path: "test-results/screenshots/admin-secret-store-credential-light-desktop.png", fullPage: true });

  await page.goto("/admin/secret-stores");
  await expect(page.getByRole("row", { name: new RegExp(store) }).locator("[data-stored-credential]")).toBeVisible();
  await page.screenshot({ path: "test-results/screenshots/admin-secret-stores-marked-light-desktop.png", fullPage: true });

  // Replacing it, then removing it once the store has an audience.
  await page.goto(storePage);
  await card.getByLabel("Role id").fill("e2e-role");
  await card.getByLabel("Secret id").fill("e2e-new-id");
  await card.getByRole("button", { name: "Replace credential" }).click();
  await expect(page.getByRole("status")).toContainText("The stored credential is set.");
  await page.getByLabel("Audience", { exact: true }).fill("vault");
  await page.getByLabel("Role", { exact: true }).fill("tidepool");
  await page.getByRole("button", { name: "Save secret store" }).click();
  await expect(page.getByRole("status")).toContainText("The secret store is saved.");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Remove credential" }).click();
  await expect(page.getByRole("status")).toContainText("The stored credential is removed.");
  await expect(card).toContainText("none, servers present identity tokens");

  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete secret store" }).click();
  await expect(page).toHaveURL(/\/admin\/secret-stores\?deleted=1$/);
});
