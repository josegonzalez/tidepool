// The providers admin pages (#31): adding a provider from a script the
// operator put in <data_dir>/providers, setting and replacing its secret
// variables, and deleting it. Screenshots go to test-results/screenshots/.
import fs from "node:fs";
import path from "node:path";
import { test, expect, attempt, swapPanel } from "../fixtures.mjs";

// The server's scripts folder; specs put scripts there as an operator
// would, since browsers never write them.
const scripts = path.join(process.env.TIDEPOOL_UI_DATA, "data", "providers");

// script puts an executable script called name in the scripts folder.
function script(name) {
  // Group or others able to write the folder or script would refuse it.
  fs.mkdirSync(scripts, { recursive: true, mode: 0o755 });
  fs.chmodSync(scripts, 0o755);
  fs.writeFileSync(path.join(scripts, name), "#!/bin/sh\nexit 64\n", { mode: 0o755 });
}

// create adds a provider called name running file, and leaves the page
// on its editor.
async function create(page, name, file) {
  script(file);
  await page.goto("/admin/providers");
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("Script", { exact: true }).selectOption(file);
  await page.getByRole("button", { name: "Add provider" }).click();
  await expect(page).toHaveURL(/\/admin\/providers\/[A-Z0-9]+\?saved=created$/);
}

test("adding, editing and deleting a provider", async ({ page }) => {
  const name = attempt("e2e-aws");
  await create(page, name, "e2e-aws.sh");
  await expect(page.getByRole("status")).toContainText("The provider is made.");

  // The new variable's name is one of those providers_allowed_env
  // lists, never one that would make the script run other code. Values
  // are write-only: a set variable shows *** and "set", never its value.
  const names = page.getByLabel("New variable name");
  await expect(names.locator("option", { hasText: "BASH_ENV" })).toHaveCount(0);
  await names.selectOption("AWS_SECRET_ACCESS_KEY");
  await page.getByLabel("New variable value").fill("s3cret-value");
  const save = page.getByRole("button", { name: "Save provider" });
  await swapPanel(page, save);
  await expect(page.getByRole("status")).toHaveText("The provider is saved.");
  const row = page.getByRole("row", { name: /AWS_SECRET_ACCESS_KEY/ });
  await expect(row.locator("[data-env-state]")).toHaveText("*** set");
  await expect(page.locator("body")).not.toContainText("s3cret-value");
  await expect(page.getByLabel("New value for AWS_SECRET_ACCESS_KEY")).toHaveValue("");

  // Replacing a value, and removing the variable. Both saves say the
  // same thing, so each waits for its own answer.
  await page.getByLabel("New value for AWS_SECRET_ACCESS_KEY").fill("another");
  await swapPanel(page, save);
  await expect(page.getByRole("status")).toHaveText("The provider is saved.");
  await expect(page.getByLabel("New value for AWS_SECRET_ACCESS_KEY")).toHaveValue("");
  await page.getByLabel("Remove AWS_SECRET_ACCESS_KEY").check();
  await swapPanel(page, save);
  await expect(page.getByRole("row", { name: /AWS_SECRET_ACCESS_KEY/ })).toHaveCount(0);

  // It's listed, and goes once deleted.
  await page.goto("/admin/providers");
  await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
  await page.getByRole("link", { name, exact: true }).click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete provider" }).click();
  await expect(page).toHaveURL(/\/admin\/providers\?deleted=1$/);
  await expect(page.getByRole("status")).toHaveText("The provider is deleted.");
  await expect(page.getByRole("link", { name, exact: true })).toHaveCount(0);
});

test("the script picker only offers the folder's scripts", async ({ page }) => {
  script("e2e-picker.sh");
  fs.writeFileSync(path.join(scripts, "e2e-notes.txt"), "not executable\n", { mode: 0o644 });
  await page.goto("/admin/providers");
  const picker = page.getByLabel("Script", { exact: true });
  await expect(picker.locator("option", { hasText: "e2e-picker.sh" })).toHaveCount(1);
  await expect(picker.locator("option", { hasText: "e2e-notes.txt" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Providers", exact: true })).toBeVisible();
});

for (const theme of ["light", "dark"]) {
  for (const [size, viewport] of Object.entries({ desktop: { width: 1280, height: 900 }, phone: { width: 390, height: 844 } })) {
    test(`screenshot: provider editor, ${theme}, ${size}`, async ({ page, context, baseURL }) => {
      await context.addCookies([{ name: "tidepool_theme", value: theme, url: baseURL }]);
      await page.setViewportSize(viewport);
      const name = `shot-${theme}-${size}`;
      await create(page, attempt(name), `${name}.sh`);
      await page.getByLabel("New variable name").selectOption("API_TOKEN");
      await page.getByLabel("New variable value").fill("secret");
      await page.getByRole("button", { name: "Save provider" }).click();
      await expect(page.getByRole("status")).toHaveText("The provider is saved.");
      await page.screenshot({ path: `test-results/screenshots/provider-${theme}-${size}.png`, fullPage: true });
      await page.goto("/admin/providers");
      await page.screenshot({ path: `test-results/screenshots/providers-${theme}-${size}.png`, fullPage: true });
    });
  }
}

// module puts an OpenTofu module folder called name in the scripts
// folder (#32).
function module(name) {
  fs.mkdirSync(scripts, { recursive: true, mode: 0o755 });
  fs.chmodSync(scripts, 0o755);
  const dir = path.join(scripts, name);
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
  fs.chmodSync(dir, 0o755);
  fs.writeFileSync(path.join(dir, "main.tf"), "# an OpenTofu module\n", { mode: 0o644 });
}

test("adding an OpenTofu provider from a module folder", async ({ page }) => {
  module("e2e-tofu");
  await page.goto("/admin/providers");
  // The type chosen shows its picker only.
  await expect(page.getByLabel("Script", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Module", { exact: true })).toBeHidden();
  await page.getByLabel("Applies an OpenTofu module").check();
  await expect(page.getByLabel("Script", { exact: true })).toBeHidden();
  const modules = page.getByLabel("Module", { exact: true });
  await expect(modules.locator("option", { hasText: /^e2e-tofu$/ })).toHaveCount(1);
  await page.getByLabel("Name", { exact: true }).fill(attempt("e2e-tofu"));
  await modules.selectOption("e2e-tofu");
  await page.getByRole("button", { name: "Add provider" }).click();
  await expect(page).toHaveURL(/\/admin\/providers\/[A-Z0-9]+\?saved=created$/);
  await expect(page.getByLabel("Module", { exact: true })).toHaveValue("e2e-tofu");
  await expect(page.getByText("OpenTofu", { exact: true })).toBeVisible();
  await page.screenshot({ path: "test-results/screenshots/provider-opentofu.png", fullPage: true });

  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete provider" }).click();
  await expect(page).toHaveURL(/\/admin\/providers\?deleted=1$/);
});

test("screenshot: adding an OpenTofu provider", async ({ page }) => {
  module("e2e-tofu-shot");
  await page.goto("/admin/providers");
  await page.getByLabel("Applies an OpenTofu module").check();
  await page.getByLabel("Name", { exact: true }).fill("digitalocean");
  await page.getByLabel("Module", { exact: true }).selectOption("e2e-tofu-shot");
  await page.screenshot({ path: "test-results/screenshots/providers-add-opentofu.png", fullPage: true });
});
