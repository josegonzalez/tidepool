// The providers admin pages (#31): adding a provider from a script the
// operator put in <data_dir>/providers, setting and replacing its secret
// variables, and deleting it. Screenshots go to test-results/screenshots/.
import fs from "node:fs";
import path from "node:path";
import { test, expect } from "../fixtures.mjs";

// The server's scripts folder; specs put scripts there as an operator
// would, since browsers never write them.
const scripts = path.join(process.env.TIDEPOOL_UI_DATA, "data", "providers");

// script puts an executable script called name in the scripts folder.
function script(name) {
  fs.mkdirSync(scripts, { recursive: true });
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

test.describe("a provider's life", () => {
  // The refused variable answers 400, which the browser logs.
  test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 400 \(Bad Request\)$/] });

  test("adding, editing and deleting a provider", async ({ page }) => {
    await create(page, "e2e-aws", "e2e-aws.sh");
    await expect(page.getByRole("status")).toContainText("The provider is made.");

    // Values are write-only: a set variable shows *** and "set", never
    // its value.
    await page.getByLabel("New variable name").fill("AWS_SECRET_ACCESS_KEY");
    await page.getByLabel("New variable value").fill("s3cret-value");
    await page.getByLabel("Passed variables").fill("AWS_PROFILE");
    await page.getByRole("button", { name: "Save provider" }).click();
    await expect(page.getByRole("status")).toHaveText("The provider is saved.");
    const row = page.getByRole("row", { name: /AWS_SECRET_ACCESS_KEY/ });
    await expect(row.locator("[data-env-state]")).toHaveText("*** set");
    await expect(page.locator("body")).not.toContainText("s3cret-value");
    await expect(page.getByLabel("New value for AWS_SECRET_ACCESS_KEY")).toHaveValue("");

    // Replacing a value, and removing the variable.
    await page.getByLabel("New value for AWS_SECRET_ACCESS_KEY").fill("another");
    await page.getByRole("button", { name: "Save provider" }).click();
    await expect(page.getByRole("status")).toHaveText("The provider is saved.");
    await page.getByLabel("Remove AWS_SECRET_ACCESS_KEY").check();
    await page.getByRole("button", { name: "Save provider" }).click();
    await expect(page.getByRole("row", { name: /AWS_SECRET_ACCESS_KEY/ })).toHaveCount(0);

    // A variable Tidepool sets is refused, and the typed name kept.
    await page.getByLabel("New variable name").fill("TIDEPOOL_MODE");
    await page.getByLabel("New variable value").fill("x");
    await page.getByRole("button", { name: "Save provider" }).click();
    await expect(page.getByRole("alert")).toContainText("TIDEPOOL_MODE");
    await expect(page.getByLabel("New variable name")).toHaveValue("TIDEPOOL_MODE");
    await expect(page.getByLabel("New variable value")).toHaveValue("");

    // It's listed, and goes once deleted.
    await page.goto("/admin/providers");
    await expect(page.getByRole("link", { name: "e2e-aws", exact: true })).toBeVisible();
    await page.getByRole("link", { name: "e2e-aws", exact: true }).click();
    page.once("dialog", (dialog) => dialog.accept());
    await page.getByRole("button", { name: "Delete provider" }).click();
    await expect(page).toHaveURL(/\/admin\/providers\?deleted=1$/);
    await expect(page.getByRole("status")).toHaveText("The provider is deleted.");
    await expect(page.getByRole("link", { name: "e2e-aws", exact: true })).toHaveCount(0);
  });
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
      await create(page, name, `${name}.sh`);
      await page.getByLabel("New variable name").fill("API_TOKEN");
      await page.getByLabel("New variable value").fill("secret");
      await page.getByRole("button", { name: "Save provider" }).click();
      await expect(page.getByRole("status")).toHaveText("The provider is saved.");
      await page.screenshot({ path: `test-results/screenshots/provider-${theme}-${size}.png`, fullPage: true });
      await page.goto("/admin/providers");
      await page.screenshot({ path: `test-results/screenshots/providers-${theme}-${size}.png`, fullPage: true });
    });
  }
}
