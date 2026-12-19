// The fleet page (#53): quota settings set and removed from its form, as
// the signed-in admin, for a member of the test's own.
import { test, expect } from "../join.mjs";

// A refused form answers with the page and a 400, which the browser notes
// in the console.
test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 4\d\d /] });

test("an admin sets and removes a quota on the fleet page", async ({ page, join }) => {
  const member = await join();
  const me = await (await member.context.request.get("/api/me")).json();

  await page.goto("/admin/fleet");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Fleet");
  await expect(page.locator(`[data-user="${me.username}"]`)).toContainText("0 / 3");

  // A limit that isn't one is refused, keeping what was typed.
  await page.getByLabel("Name", { exact: true }).fill(me.username);
  await page.getByLabel("Quota", { exact: true }).selectOption("concurrent_vms");
  await page.getByLabel("Limit", { exact: true }).fill("lots");
  await page.getByLabel("Action", { exact: true }).selectOption("block");
  await page.getByRole("button", { name: "Set quota" }).click();
  await expect(page.getByText("The limit is not valid")).toBeVisible();
  await expect(page.getByLabel("Name", { exact: true })).toHaveValue(me.username);

  await page.getByLabel("Limit", { exact: true }).fill("5");
  await page.getByRole("button", { name: "Set quota" }).click();
  await expect(page).toHaveURL(/\/admin\/fleet\?done=set$/);
  await expect(page.getByText("The quota is set.")).toBeVisible();
  await expect(page.locator(`[data-user="${me.username}"]`)).toContainText("0 / 5");
  const row = page.locator(`[data-override="user:${me.username}:concurrent_vms"]`);
  await expect(row).toContainText("block");

  page.once("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Remove" }).click();
  await expect(page).toHaveURL(/\/admin\/fleet\?done=cleared$/);
  await expect(row).toHaveCount(0);
  await expect(page.locator(`[data-user="${me.username}"]`)).toContainText("0 / 3");
});
