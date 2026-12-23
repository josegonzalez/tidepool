// Warnings before the idle and lifetime actions (#52): the banner on a
// server's page and its home card, which shows live once the warning is
// sent, and its Pause and Extend buttons. The templates' timers are
// a second longer than their warning's lead, so the warning is due as
// soon as they begin.
import { test } from "../join.mjs";
import { expect, attempt } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected, checkTimers } from "../servers.mjs";

// runningServer makes a running server of the member's.
async function runningServer(member, request) {
  const vm = await createServer(member, { name: attempt("calm-heron") });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");
  return vm;
}

// warned runs the timers until the banner shows, as the warning's lead
// is a second short of the timer and comes due a second after it began.
async function warned(request, banner) {
  await expect(async () => {
    await checkTimers(request);
    await expect(banner).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 10_000 });
}

test("a warning before the idle action, paused from its banner", async ({ join, request }) => {
  const { member } = await serverMember(join, request, {}, { idle_timeout: "10m", warnings: ["9m59s"] });
  const { page } = member;
  const vm = await runningServer(member, request);

  // The page shows the warning live, as the stream says it was sent.
  await page.goto("/vms/" + vm.id);
  const banner = page.locator('[data-warning="idle"]');
  await warned(request, banner);
  await expect(banner).toContainText(/Stops for being idle in \d+ minutes?, at/);
  await expect(page.locator('[data-timers] [data-timer="idle"]')).toHaveClass(/chip-(warn|danger)/);
  await expect(banner.getByRole("button", { name: "Pause" })).toBeVisible();
  await expect(banner.getByRole("button", { name: /^Extend/ })).toHaveCount(0);
  await page.screenshot({ path: "test-results/screenshots/server-warning.png", fullPage: true });

  // The home card shows it too, and its Pause goes back home.
  await page.goto("/");
  const card = page.getByRole("article", { name: vm.name });
  await expect(card.locator('[data-warning="idle"]')).toContainText("Stops for being idle");
  await page.screenshot({ path: "test-results/screenshots/home-warning-card.png", fullPage: true });
  await card.locator("#card-warning-pause-" + vm.id).click();
  await expect(page).toHaveURL(/\/$/);
  await expect(card.locator("[data-pause]")).toContainText(`by ${member.username}`);
  await expect(card.locator("[data-warning]")).toHaveCount(0);
});

test("a warning before the lifetime action, extended from its banner", async ({ join, request }) => {
  const { member } = await serverMember(join, request, {}, { max_lifetime: "10m", warnings: ["9m59s"] });
  const { page } = member;
  const vm = await runningServer(member, request);
  await page.goto("/vms/" + vm.id);
  const banner = page.locator('[data-warning="lifetime"]');
  await warned(request, banner);
  await expect(banner).toContainText(/Terminates for reaching its lifetime in \d+ minutes?/);
  await banner.getByRole("button", { name: "Extend 1h" }).click();
  await expect(page).toHaveURL(new RegExp(`/vms/${vm.id}$`));
  await expect(page.locator("[data-timers]")).toContainText("(extended by 1h)");
  await expect(page.locator("[data-warning]")).toHaveCount(0);
});
