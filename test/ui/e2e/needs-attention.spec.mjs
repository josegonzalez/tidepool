// The needs attention page (#33): instances the provider lists with the
// installation's label but no server records show up after a check, and
// are adopted or destroyed from the page. provider.sh lists the lines of
// the run's UI_LIST_FILE (playwright.config.mjs), which this spec writes
// as an operator's cloud would have them.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { test } from "../join.mjs";
import { expect, attempt } from "../fixtures.mjs";

const listFile = path.join(process.env.TIDEPOOL_UI_DATA, "ui-list");

// serverID returns a random id shaped like a server's.
function serverID() {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  return Array.from(crypto.randomBytes(26), (b) => alphabet[b % 32]).join("");
}

// itemRow is the page's row for the orphan instance with id instance.
const itemRow = (page, instance) =>
  page.locator('tr[data-kind="orphan_resource"]').filter({ has: page.locator("code", { hasText: instance }) });

test("adopting and destroying orphan instances", async ({ page, request, join }) => {
  // The adopted server goes to a member of its own, so the admin's home
  // page keeps no servers (shell.spec.mjs).
  const member = await join();
  const suffix = crypto.randomBytes(4).toString("hex");
  const template = "needs-" + suffix;
  const answer = await request.post("/api/admin/templates", {
    data: { name: template, spec: { provider: "docker", image: "tidepool-go", regions: ["nyc3"], agent_install: "prebaked" } },
  });
  expect(answer.status()).toBe(201);
  const kept = `ui-kept-${suffix}`;
  const gone = `ui-gone-${suffix}`;
  const keptID = serverID();
  fs.appendFileSync(listFile, `${kept} running ${keptID}\n${gone} stopped ${serverID()}\n`);

  // Check now queues a check; the page shows what it found on a reload.
  await page.goto("/admin/needs-attention");
  await expect(page.getByRole("link", { name: "Needs attention" })).toHaveAttribute("aria-current", "page");
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page).toHaveURL(/\/admin\/needs-attention\?done=checked$/);
  await expect(page.getByRole("status")).toContainText("A check is queued.");
  await expect
    .poll(async () => {
      await page.reload();
      return itemRow(page, gone).count();
    }, { timeout: 20_000 })
    .toBe(1);
  const row = itemRow(page, kept);
  await expect(row).toContainText("orphan instance");
  await expect(row).toContainText(`labelled for ${keptID}, which no server has`);
  await expect(page.locator('tr[data-check="docker"]')).toContainText("listed");
  await page.screenshot({ path: "test-results/screenshots/needs-attention.png", fullPage: true });

  // Adopting makes a server under the label's id, waiting for its agent.
  const name = attempt("adopted-" + suffix).slice(0, 32);
  await row.getByText("Adopt", { exact: true }).click();
  await row.getByLabel("Owner").fill(member.username);
  await row.getByLabel("Template").selectOption(template);
  await row.getByLabel("Name").fill(name);
  await row.getByRole("button", { name: "Adopt instance" }).click();
  await expect(page).toHaveURL(/\?done=adopted$/);
  await expect(page.getByRole("status")).toContainText("The instance is adopted.");
  await expect(itemRow(page, kept)).toHaveCount(0);
  const vm = await (await request.get("/api/vms/" + keptID)).json();
  expect(vm).toMatchObject({ name, state: "bootstrapping", instance_id: kept });

  // Destroying asks first, then runs as a job: the item leaves the list
  // once the provider no longer lists the instance.
  page.once("dialog", (dialog) => dialog.accept());
  await itemRow(page, gone).getByRole("button", { name: "Destroy" }).click();
  await expect(page).toHaveURL(/\?done=destroy$/);
  await expect(page.getByRole("status")).toContainText("The instance is being destroyed.");
  await expect
    .poll(async () => {
      await page.reload();
      return itemRow(page, gone).count();
    }, { timeout: 20_000 })
    .toBe(0);
  expect(fs.readFileSync(listFile, "utf8")).not.toContain(gone);
});
