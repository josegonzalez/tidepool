// Volumes (#56): the new-server form's data volume size, the server
// page's storage card with its home and data volumes, a second server's
// fresh home, and the volumes list. The member's template is on the
// "volumes" provider, provider.sh with UI_VOLUMES set, which makes
// volumes but can't attach them later. Screenshots go to
// test-results/screenshots/.
import { test } from "../join.mjs";
import { expect, attempt } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

test("a server's volumes show on its page and in the volumes list", async ({ join, request }) => {
  const { member } = await serverMember(join, request, {}, { provider: "volumes" });
  const { page } = member;
  const name = attempt("kept");

  await page.goto("/vms/new");
  const size = page.getByLabel("Data volume", { exact: true });
  await expect(size).toHaveAttribute("placeholder", "50G");
  await page.getByLabel("Name", { exact: true }).fill(name);
  await size.fill("60G");
  await page.getByRole("button", { name: "Create server" }).click();

  await expect(page).toHaveURL(/\/vms\/[a-z2-7]{26}$/);
  const id = page.url().split("/").pop();
  await waitForState(member, id, "bootstrapping");
  await agentConnected(request, id);
  await page.reload();
  const storage = page.locator("[data-storage]");
  await expect(storage.getByRole("heading", { name: "Storage" })).toBeVisible();
  const rows = storage.locator("tbody tr");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0).locator('[data-label="Volume"]')).toHaveText("home");
  await expect(rows.nth(0).locator('[data-label="Size"]')).toHaveText("20G");
  await expect(rows.nth(1).locator('[data-label="Volume"]')).toHaveText("data");
  await expect(rows.nth(1).locator('[data-label="Mounted at"]')).toHaveText("/workspace");
  await expect(rows.nth(1).locator('[data-label="Size"]')).toHaveText("60G");
  await expect(rows.nth(1).locator('[data-label="State"]')).toHaveText("attached");
  await expect(page.locator("[data-fresh-home]")).toHaveCount(0);
  await page.screenshot({ path: "test-results/screenshots/server-storage.png", fullPage: true });

  // A second server gets a fresh home, and says where the real one is.
  const second = await createServer(member, { name: attempt("second") });
  await waitForState(member, second.id, "bootstrapping");
  await page.goto("/vms/" + second.id);
  const fresh = page.locator("[data-fresh-home]");
  await expect(fresh).toContainText("fresh, empty home");
  await expect(fresh.getByRole("link", { name })).toHaveAttribute("href", "/vms/" + id);
  await page.screenshot({ path: "test-results/screenshots/server-fresh-home.png", fullPage: true });

  // The volumes list has the home and both data volumes.
  await page.locator("[data-storage]").getByRole("link", { name: "All your volumes" }).click();
  await expect(page).toHaveURL(/\/volumes$/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Volumes");
  const list = page.locator(".volumes-table tbody tr");
  await expect(list).toHaveCount(3);
  const kept = list.filter({ has: page.locator('[data-label="Server name"]', { hasText: name }) });
  await expect(kept.locator('[data-label="Attached to"]').getByRole("link", { name })).toHaveAttribute("href", "/vms/" + id);
  await expect(kept.locator('[data-label="Provider"]')).toHaveText("volumes");
  await page.screenshot({ path: "test-results/screenshots/volumes-list.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "test-results/screenshots/volumes-list-mobile.png", fullPage: true });
});

// Snapshots (#60): take one from the storage card, restore it into a new
// data volume from the volumes list, then delete the snapshot and the
// restored volume, each after a confirmation.
test("a volume's snapshot is restored and deleted from the volumes list", async ({ join, request }) => {
  const { member } = await serverMember(join, request, {}, { provider: "volumes" });
  const { page } = member;
  const server = await createServer(member, { name: attempt("snap") });
  await waitForState(member, server.id, "bootstrapping");
  await page.goto("/vms/" + server.id);
  const data = page.locator("[data-storage] tbody tr").filter({ has: page.locator('[data-label="Volume"]', { hasText: "data" }) });
  await data.getByRole("button", { name: /^Take a snapshot of the data volume of / }).click();
  await expect(page).toHaveURL(new RegExp("/vms/" + server.id + "$"));

  await page.goto("/volumes");
  const snapshot = page.locator(".snapshots-table tbody tr");
  await expect(async () => {
    await page.reload();
    await expect(snapshot.locator('[data-label="State"]')).toHaveText("available", { timeout: 1000 });
  }).toPass();
  const copy = attempt("copy");
  await snapshot.getByLabel("Server name for the restored volume").fill(copy);
  await snapshot.getByRole("button", { name: /^Restore the snapshot of / }).click();
  await expect(page.locator("[data-volumes-notice]")).toContainText("Restoring the snapshot");
  const restored = page.locator(".volumes-table tbody tr").filter({ has: page.locator('[data-label="Server name"]', { hasText: copy }) });
  await expect(async () => {
    await page.reload();
    await expect(restored.locator('[data-label="State"]')).toContainText("available", { timeout: 1000 });
  }).toPass();
  await expect(restored.locator("[data-expires]")).toContainText("unless attached");
  await page.screenshot({ path: "test-results/screenshots/volumes-snapshots.png", fullPage: true });

  page.once("dialog", (dialog) => dialog.accept());
  await snapshot.getByRole("button", { name: /^Delete the snapshot taken / }).click();
  await expect(page.locator("[data-volumes-notice]")).toContainText("Deleting the snapshot");
  page.once("dialog", (dialog) => dialog.accept());
  await restored.getByRole("button", { name: "Delete the data volume of " + copy }).click();
  await expect(page.locator("[data-volumes-notice]")).toContainText("Deleting the volume");
  await expect(async () => {
    await page.reload();
    await expect(page.locator("[data-empty=snapshots]")).toBeVisible({ timeout: 1000 });
    await expect(restored).toHaveCount(0, { timeout: 1000 });
  }).toPass();
});
