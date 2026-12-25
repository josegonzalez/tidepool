// Home seeding (#59): a user's home files and archives on the account
// page, and a template's home files on the template editor's page.
// Screenshots go to test-results/screenshots/.
import { test as joinTest, expect } from "../join.mjs";
import { test, attempt } from "../fixtures.mjs";

// tar makes a tar archive holding one file.
function tar(name, content) {
  const data = Buffer.from(content);
  const header = Buffer.alloc(512);
  const put = (text, at) => header.write(text, at, "ascii");
  put(name, 0);
  put("0000644\0", 100);
  put("0000000\0", 108);
  put("0000000\0", 116);
  put(data.length.toString(8).padStart(11, "0") + "\0", 124);
  put("00000000000\0", 136);
  put("        ", 148);
  put("0", 156);
  put("ustar\0", 257);
  put("00", 263);
  let sum = 0;
  for (const b of header) sum += b;
  put(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  const pad = Buffer.alloc((512 - (data.length % 512)) % 512);
  return Buffer.concat([header, data, pad, Buffer.alloc(1024)]);
}

joinTest("home files and archives are added, edited and deleted", async ({ join }) => {
  const { page, allowStatus } = await join();
  allowStatus(400);
  await page.goto("/account");
  await page.getByRole("navigation", { name: "Account" }).getByRole("link", { name: "Home files" }).click();
  await expect(page).toHaveURL(/\/account\/home$/);
  await expect(page).toHaveTitle("Home files · Tidepool");
  await expect(page.getByText("You have no home files")).toBeVisible();
  await expect(page.getByText("You have no archives")).toBeVisible();

  // A path out of the home is refused, and the form keeps what was typed.
  await page.getByLabel("Path", { exact: true }).fill("../escape");
  await page.getByLabel("Content", { exact: true }).fill("x");
  await page.getByRole("button", { name: "Add file" }).click();
  await expect(page.getByRole("alert")).toContainText("path");
  await expect(page.getByRole("alert")).toBeFocused();
  await expect(page.getByLabel("Path", { exact: true })).toHaveValue("../escape");

  await page.getByLabel("Path", { exact: true }).fill(".gitconfig");
  await page.getByLabel("Mode", { exact: true }).fill("0600");
  // htmx settles the swapped form's attributes after a moment; a value
  // typed before then can be lost, so check it stuck.
  await expect(page.locator("#file_mode")).toHaveValue("0600");
  await page.getByLabel("Content", { exact: true }).fill("[user]\n  name = {{user.name}}\n");
  await page.getByRole("button", { name: "Add file" }).click();
  await expect(page.getByRole("status")).toHaveText("The home file is added.");
  await expect(page.locator("[data-count]")).toHaveText("1 of 100");
  const file = page.locator('.home-file[data-file=".gitconfig"]');
  await expect(file).toContainText("0600");

  await file.locator("summary").click();
  await file.getByLabel("Content").fill("[user]\n  email = {{user.email}}\n");
  await file.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status")).toHaveText("The home file is saved.");

  await page.getByLabel("Upload an archive").setInputFiles({ name: "dotfiles.tar", mimeType: "application/x-tar", buffer: tar(".vimrc", "set number\n") });
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("The archive is uploaded.");
  const row = page.getByRole("row", { name: /dotfiles\.tar/ });
  await expect(row).toContainText("tar");
  await page.screenshot({ path: "test-results/screenshots/account-home-files-light-desktop.png", fullPage: true });

  // Something that isn't an archive is refused.
  await page.getByLabel("Upload an archive").setInputFiles({ name: "notes.tar", mimeType: "application/x-tar", buffer: Buffer.from("not a tar") });
  await page.getByRole("button", { name: "Upload", exact: true }).click();
  await expect(page.getByRole("alert")).toBeVisible();

  page.once("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Delete the archive dotfiles.tar" }).click();
  await expect(page.getByRole("status")).toHaveText("The archive is deleted.");
  await expect(page.getByText("You have no archives")).toBeVisible();

  await page.locator('.home-file[data-file=".gitconfig"] summary').click();
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete the home file .gitconfig" }).click();
  await expect(page.getByRole("status")).toHaveText("The home file is deleted.");
  await expect(page.getByText("You have no home files")).toBeVisible();
});

test("a template's home files are published as a version", async ({ page }) => {
  const name = attempt("home-seed");
  await page.goto("/admin/templates/new");
  await page.waitForFunction(() => window.Alpine !== undefined);
  await expect(page.locator(".tf-homefiles")).toContainText("add them once the template is created");
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("Provider", { exact: true }).fill("docker");
  await page.getByRole("button", { name: "Create template" }).click();
  await expect(page).toHaveURL(/\/admin\/templates\/[A-Z0-9]+\?created=1$/);
  const editor = new URL(page.url()).pathname;

  await expect(page.locator(".tf-homefiles")).toContainText("Home files (0)");
  await page.locator(".tf-homefiles").getByRole("link", { name: "Edit" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(`Home files and secrets: ${name}`);
  const add = page.getByRole("region", { name: "New home file" });
  await add.getByLabel("Path").fill(".bashrc");
  await add.getByLabel("Content").fill("export EDITOR=vim\n");
  await page.getByRole("button", { name: "Publish v2" }).first().click();
  await expect(page.getByRole("status")).toHaveText("Published version 2.");
  await expect(page.getByRole("region", { name: ".bashrc" }).getByLabel("Mode")).toHaveValue("0644");
  await page.screenshot({ path: "test-results/screenshots/template-home-files-light-desktop.png", fullPage: true });

  // Publishing the same files makes no version.
  await page.getByRole("button", { name: "Publish v3" }).first().click();
  await expect(page.getByRole("status")).toHaveText("Nothing changed, so no version was published.");

  await page.goto(editor);
  await expect(page.locator(".tf-homefiles")).toContainText("Home files (1)");
});
