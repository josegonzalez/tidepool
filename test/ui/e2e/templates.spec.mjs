// The template editor (#30): creating a template, counting unpublished
// changes, resetting a field to inherit, publishing through the dialog,
// and the warning before leaving with unpublished changes. Screenshots go
// to test-results/screenshots/.
import { test, expect, attempt } from "../fixtures.mjs";

// create makes a template named name, or name made unique to a retry
// (attempt), through the new-template page, leaves the page on its editor
// and returns the name it used.
async function create(page, base) {
  const name = attempt(base);
  await page.goto("/admin/templates/new");
  await page.waitForFunction(() => window.Alpine !== undefined);
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("Provider", { exact: true }).fill("docker");
  await page.getByLabel("Image", { exact: true }).fill("tidepool-go");
  await page.getByLabel("Regions", { exact: true }).fill("nyc3, sfo3");
  await page.getByRole("button", { name: "Create template" }).click();
  await expect(page).toHaveURL(/\/admin\/templates\/[A-Z0-9]+\?created=1$/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(`Template: ${name}`);
  await page.waitForFunction(() => window.Alpine !== undefined);
  return name;
}

test("creating, editing and publishing a template", async ({ page }) => {
  const name = await create(page, "go-dev");
  await expect(page.getByText("v1 published")).toBeVisible();
  await expect(page.getByRole("status")).toHaveText("Created the template.");
  // Set fields show a reset button; the others the inherit mark.
  const provider = page.locator('.tf[data-key="provider"]');
  await expect(provider).toHaveClass(/tf-set/);
  await expect(provider.getByRole("button", { name: "Inherit the global default for provider" })).toBeVisible();
  const idle = page.locator('.tf[data-key="idle_timeout"]');
  await expect(idle).not.toHaveClass(/tf-set/);
  await expect(idle.locator(".tf-inherit")).toBeVisible();

  // Editing counts as a change; resetting it takes it back.
  const changes = page.locator(".tpl-changes");
  await expect(changes).toBeHidden();
  const idleDefault = await page.getByLabel("Idle", { exact: true }).inputValue();
  await page.getByLabel("Idle", { exact: true }).fill("3h");
  await expect(changes).toHaveText("1 unpublished change");
  await expect(idle).toHaveClass(/tf-set/);
  await idle.getByRole("button", { name: "Inherit the global default for idle_timeout" }).click();
  await expect(page.getByLabel("Idle", { exact: true })).toHaveValue(idleDefault);
  await expect(changes).toBeHidden();

  // Two changes and an inherited field, through the publish dialog.
  await page.getByLabel("Idle", { exact: true }).fill("3h");
  await page.locator('select[name="f.recording"]').selectOption("output_input");
  await page.locator('.tf[data-key="regions"]').getByRole("button", { name: "Inherit the global default for regions" }).click();
  await expect(changes).toHaveText("3 unpublished changes");
  await page.getByRole("button", { name: "Publish v2" }).click();
  const dialog = page.getByRole("dialog", { name: `Publish ${name} v2` });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Changed: regions (inherits), idle timeout (3h), recording (output_input)");
  await page.screenshot({ path: "test-results/screenshots/template-publish-light-desktop.png" });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await page.getByRole("button", { name: "Publish v2" }).click();
  await dialog.getByLabel("Apply policy changes to running servers").check();
  await dialog.getByRole("button", { name: "Publish", exact: true }).click();

  await expect(page).toHaveURL(/\?published=2$/);
  await expect(page.getByText("v2 published")).toBeVisible();
  await expect(page.getByLabel("Idle", { exact: true })).toHaveValue("3h");
  await expect(page.locator('.tf[data-key="regions"]')).not.toHaveClass(/tf-set/);
  await expect(page.locator(".tpl-versions")).toContainText("policy applied");

  // The list shows it.
  await page.goto("/admin/templates");
  await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
});

test("setting provider options", async ({ page }) => {
  await create(page, "docker-options");
  const options = page.locator('textarea[name="f.provider_options"]');
  const field = page.locator('.tf[data-key="provider_options"]');
  await expect(options).toHaveValue("");
  await expect(field).not.toHaveClass(/tf-set/);
  await options.fill("storage=volume\nruntime=runsc");
  await expect(page.locator(".tpl-changes")).toHaveText("1 unpublished change");
  await expect(field).toHaveClass(/tf-set/);
  await page.getByRole("button", { name: "Publish v2" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
  await expect(page).toHaveURL(/\?published=2$/);
  // The options come back sorted by name.
  await expect(options).toHaveValue("runtime=runsc\nstorage=volume");
  await expect(field).toHaveClass(/tf-set/);
  await page.screenshot({ path: "test-results/screenshots/template-provider-options-light-desktop.png", fullPage: true });

  // Resetting the field inherits no options.
  await field.getByRole("button", { name: "Inherit the global default for provider_options" }).click();
  await expect(options).toHaveValue("");
  await expect(page.locator(".tpl-changes")).toHaveText("1 unpublished change");
});

test("a privileged runtime warns that it is root on its host", async ({ page }) => {
  await create(page, "privileged");
  const options = page.locator('textarea[name="f.provider_options"]');
  const warning = page.locator("[data-privileged-warning]");
  await expect(warning).toBeHidden();
  await options.fill("storage=volume\n runtime = privileged ");
  await expect(warning).toBeVisible();
  await expect(warning).toContainText("root on its Docker host");
  await options.fill("runtime=runc");
  await expect(warning).toBeHidden();
  // A published privileged runtime shows the warning when the page opens.
  await options.fill("runtime=privileged");
  await page.getByRole("button", { name: "Publish v2" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
  await expect(page).toHaveURL(/\?published=2$/);
  await expect(warning).toBeVisible();
});

test("devcontainers without owner sudo warn that the docker group is root", async ({ page }) => {
  await create(page, "contained");
  const warning = page.locator("[data-docker-root-warning]");
  const devcontainers = page.getByLabel("devcontainers", { exact: true });
  const sudo = page.getByLabel("owner sudo", { exact: true });
  await expect(sudo).toBeChecked();
  await expect(warning).toBeHidden();
  // With sudo the owner is root already; without it the docker group
  // still makes them root.
  await devcontainers.check();
  await expect(warning).toBeHidden();
  await sudo.uncheck();
  await expect(warning).toBeVisible();
  await expect(warning).toContainText("the docker group makes the owner root on the server");
  await devcontainers.uncheck();
  await expect(warning).toBeHidden();
  // Published so, the warning shows when the page opens.
  await devcontainers.check();
  await page.getByRole("button", { name: "Publish v2" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
  await expect(page).toHaveURL(/\?published=2$/);
  await expect(warning).toBeVisible();
});

test.describe("invalid provider options", () => {
  test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 400 \(Bad Request\)$/] });

  test("are shown on the field, naming the option", async ({ page }) => {
    await create(page, "bad-options");
    await page.locator('textarea[name="f.provider_options"]').fill("runtime=runsc\nbad-name=x");
    await page.getByRole("button", { name: "Publish v2" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("The template can't be saved: fix the fields below.");
    const field = page.locator('.tf[data-key="provider_options"]');
    await expect(field).toHaveClass(/tf-error/);
    await expect(field.locator(".tf-message")).toContainText("bad-name: the name must be");
    await expect(page.locator('textarea[name="f.provider_options"]')).toHaveValue("runtime=runsc\nbad-name=x");
  });
});

test("leaving with unpublished changes asks first", async ({ page }) => {
  await create(page, "leave-me");
  await page.getByLabel("Size", { exact: true }).fill("s-4vcpu-8gb");
  await expect(page.locator(".tpl-changes")).toHaveText("1 unpublished change");
  const asked = page.waitForEvent("dialog");
  const leaving = page.getByRole("link", { name: "Activity" }).first().click({ noWaitAfter: true });
  const dialog = await asked;
  expect(dialog.type()).toBe("beforeunload");
  await dialog.dismiss();
  await leaving;
  await expect(page).toHaveURL(/\/admin\/templates\/[A-Z0-9]+/);
  await expect(page.getByLabel("Size", { exact: true })).toHaveValue("s-4vcpu-8gb");
});

test.describe("invalid fields", () => {
  // The editor answers a template that doesn't validate with 400, which
  // the browser notes in the console.
  test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 400 \(Bad Request\)$/] });

  test("are shown against their keys", async ({ page }) => {
    await create(page, "broken");
    await page.getByLabel("Idle", { exact: true }).fill("soon");
    await page.getByRole("button", { name: "Publish v2" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("The template can't be saved: fix the fields below.");
    await expect(page.locator('.tf[data-key="idle_timeout"]')).toHaveClass(/tf-error/);
    await expect(page.getByLabel("Idle", { exact: true })).toHaveValue("soon");
    // The draft is still counted from the published version.
    await page.waitForFunction(() => window.Alpine !== undefined);
    await expect(page.locator(".tpl-changes")).toHaveText("1 unpublished change");
    await page.getByRole("button", { name: "Publish v2" }).click();
    await expect(page.getByRole("dialog")).toContainText("Changed: idle timeout (soon)");
  });
});

test.describe("a stale page", () => {
  // Publishing over someone else's version answers 409.
  test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 409 \(Conflict\)$/] });

  test("can't undo another publish", async ({ page, context }) => {
    await create(page, "shared");
    const other = await context.newPage();
    await other.goto(page.url());
    await other.waitForFunction(() => window.Alpine !== undefined);
    await other.getByLabel("Size", { exact: true }).fill("s-2vcpu-4gb");
    await other.getByRole("button", { name: "Publish v2" }).click();
    await other.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
    await expect(other).toHaveURL(/\?published=2$/);
    await other.close();

    await page.getByLabel("Image", { exact: true }).fill("mine");
    await page.getByRole("button", { name: "Publish v2" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Publish", exact: true }).click();
    await expect(page.getByRole("alert")).toContainText("Someone published a new version since you opened this page");
    await expect(page.getByLabel("Image", { exact: true })).toHaveValue("mine");
    await expect(page.getByRole("link", { name: "Open the current version" })).toBeVisible();
  });

  test("can't undo a rename, also when sent again", async ({ page, request }) => {
    const name = await create(page, "renamed");
    const id = page.url().match(/templates\/([A-Z0-9]+)/)[1];
    const answer = await request.patch(`/api/admin/templates/${id}`, { data: { name: name + "-now" } });
    expect(answer.status()).toBe(200);
    await page.getByLabel("Image", { exact: true }).fill("mine");
    for (const again of [false, true]) {
      await page.getByRole("button", { name: "Publish v2" }).click();
      const dialog = page.getByRole("dialog");
      const policy = dialog.getByLabel("Apply policy changes to running servers");
      await expect(policy).toBeChecked({ checked: again });
      await policy.check();
      const refused = page.waitForResponse((r) => r.request().method() === "POST" && r.status() === 409);
      await dialog.getByRole("button", { name: "Publish", exact: true }).click();
      await refused;
      await expect(dialog).toBeHidden();
      await page.waitForFunction(() => window.Alpine !== undefined);
      await expect(page.getByRole("alert")).toContainText("someone renamed the template since you opened this page");
      await expect(page.getByRole("heading", { level: 1 })).toHaveText(`Template: ${name}-now`);
      await expect(page.getByLabel("Name", { exact: true })).toHaveValue(name);
      await expect(page.getByLabel("Image", { exact: true })).toHaveValue("mine");
      await expect(page.locator(".tpl-changes")).toHaveText("1 unpublished change");
    }
    const now = await (await request.get(`/api/admin/templates/${id}`)).json();
    expect([now.name, now.version]).toEqual([name + "-now", 1]);
  });
});

for (const theme of ["light", "dark"]) {
  for (const [size, viewport] of Object.entries({ desktop: { width: 1280, height: 900 }, phone: { width: 390, height: 844 } })) {
    test(`screenshot: template editor, ${theme}, ${size}`, async ({ page, context, baseURL }) => {
      await context.addCookies([{ name: "tidepool_theme", value: theme, url: baseURL }]);
      await page.setViewportSize(viewport);
      await create(page, `shot-${theme}-${size}`);
      await page.getByLabel("Idle", { exact: true }).fill("1h");
      await page.locator('select[name="f.recording"]').selectOption("output_input");
      await expect(page.locator(".tpl-changes")).toHaveText("2 unpublished changes");
      await page.screenshot({ path: `test-results/screenshots/template-${theme}-${size}.png`, fullPage: true });
    });
  }
}
