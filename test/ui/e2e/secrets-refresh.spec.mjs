// Refreshing a running server's secrets (#241) from its page, which
// the progress log shows. The suite's servers have no agent, so the
// refresh can't be started, which the page says, and the log too.
// Screenshots go to test-results/screenshots/.
import { test, expect } from "../join.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

test("a server's owner can refresh its secrets from its page", async ({ join, request }) => {
  const { member, template } = await serverMember(join, request);
  const { page } = member;
  member.allowStatus(409);
  const vm = await createServer(member, { template });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");
  await page.goto("/vms/" + vm.id);
  const card = page.locator("[data-secrets-refresh]");
  await expect(card.getByRole("link", { name: "Your secrets" })).toHaveAttribute("href", "/account/secrets");
  await expect(card).toContainText("Only sessions you start afterwards get the new variables");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await card.screenshot({ path: "test-results/screenshots/server-secrets-refresh-card-light-desktop.png" });
  await card.getByRole("button", { name: "Refresh secrets" }).click();
  await expect(page).toHaveTitle(/^Secrets on /);
  await expect(page.locator("[data-secrets-error]")).toContainText("The secrets can't be refreshed");
  await page.getByRole("link", { name: "Back to the server" }).click();
  const log = page.locator(".progress-log");
  await expect(log).toContainText("secrets started: the owner asked to fetch the server's secrets again");
  await expect(log).toContainText("secrets failed: the server's agent couldn't be asked");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: "test-results/screenshots/server-secrets-refresh-light-desktop.png", fullPage: true });
});
