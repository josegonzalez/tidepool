// Sharing a server (PRD §7.17.1, §14.3): the Sharing card on the
// server's page shares it with a user under a permission set and stops
// sharing it, and the user it is shared with sees it in their list and
// on its page, with what their grant holds, and can leave.
// Screenshots go to test-results/screenshots/.
import crypto from "node:crypto";
import { test } from "../join.mjs";
import { expect, attempt, swapPanel } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

test("sharing a server, using it as a guest, and leaving", async ({ join, request }) => {
  const { member: owner } = await serverMember(join, request);
  const suffix = crypto.randomBytes(4).toString("hex");
  const pairing = "pairing-" + suffix;
  let answer = await request.post("/api/admin/permission-sets", {
    data: { name: pairing, permissions: { server: ["connect", "stop", "view_sessions"] } },
  });
  expect(answer.status()).toBe(201);
  const vm = await createServer(owner, { name: attempt("brave-otter") });
  await waitForState(owner, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(owner, vm.id, "running");

  // Until an admin lists a set as grantable, the owner has none to grant.
  await owner.page.goto("/vms/" + vm.id);
  const card = owner.page.locator("[data-sharing]");
  await expect(card.locator('[data-empty="grants"]')).toHaveText("Not shared with anyone.");
  await expect(card.locator("[data-no-sets]")).toBeVisible();
  await owner.page.goto("about:blank");
  answer = await request.post("/api/admin/permission-sets", {
    data: { name: "sharers-" + suffix, permissions: { grantable: [pairing] } },
  });
  expect(answer.status()).toBe(201);
  const me = await (await owner.context.request.get("/api/me")).json();
  answer = await request.put(`/api/users/${me.id}/permission-sets/${(await answer.json()).id}`);
  expect(answer.ok()).toBe(true);

  const guest = await join();
  await guest.page.goto("/vms");
  await expect(guest.page.getByRole("link", { name: vm.name })).toHaveCount(0);
  await guest.page.goto("about:blank");

  // The owner shares it; the card says what the guest's account is.
  await owner.page.goto("/vms/" + vm.id);
  await expect(card).toContainText("As root on this server, its owner can see those accounts and their files.");
  // An unknown user is refused on the card.
  owner.allowStatus(404);
  await owner.page.getByLabel("Share with").fill("nobody-" + suffix);
  await swapPanel(owner.page, owner.page.getByRole("button", { name: "Share", exact: true }));
  await expect(owner.page.locator("#vm-sharing-error")).toHaveText(/No such user/);
  await owner.page.getByLabel("Share with").fill(guest.username);
  await owner.page.getByLabel("Permission set").selectOption({ label: pairing });
  await swapPanel(owner.page, owner.page.getByRole("button", { name: "Share", exact: true }));
  const grant = card.locator(`[data-grant="user:${guest.username}"]`);
  await expect(grant).toContainText(pairing + ": connect, view sessions, stop");
  await expect(grant).toContainText("by " + owner.username);
  await owner.page.screenshot({ path: "test-results/screenshots/server-sharing-owner.png", fullPage: true });

  // The guest finds it in their list, marked with its owner, and on its
  // page sees what they may do there: stop it, not terminate it.
  await guest.page.goto("/vms");
  const row = guest.page.locator("tr", { has: guest.page.getByRole("link", { name: vm.name }) });
  await expect(row.locator("[data-shared-by]")).toHaveText("shared by " + owner.username);
  await guest.page.screenshot({ path: "test-results/screenshots/servers-shared.png", fullPage: true });
  await guest.page.getByRole("link", { name: vm.name }).click();
  await expect(guest.page.locator("[data-shared-with-you]")).toHaveText(
    `${owner.username} shared this server with you. You can: connect, view sessions, stop.`,
  );
  await expect(guest.page.locator("[data-sharing]")).toContainText(
    `${owner.username} is root on this server and can see that account and its files`,
  );
  await expect(guest.page.getByRole("link", { name: "Open web terminal" })).toBeVisible();
  await expect(guest.page.getByRole("button", { name: "Stop", exact: true })).toBeVisible();
  await expect(guest.page.getByRole("button", { name: "Terminate" })).toHaveCount(0);
  await expect(guest.page.getByRole("button", { name: "Extend" })).toHaveCount(0);
  await expect(guest.page.getByRole("button", { name: "Add preview" })).toHaveCount(0);
  await expect(guest.page.locator("[data-grant]")).toHaveCount(0);
  await guest.page.screenshot({ path: "test-results/screenshots/server-sharing-guest.png", fullPage: true });
  await guest.page.setViewportSize({ width: 390, height: 844 });
  await guest.page.screenshot({ path: "test-results/screenshots/server-sharing-guest-phone.png", fullPage: true });
  await guest.page.setViewportSize({ width: 1280, height: 720 });

  // Leaving takes it out of their list. The page's own reload may find
  // the server gone first.
  guest.allowStatus(404);
  guest.page.once("dialog", (dialog) => dialog.accept());
  await guest.page.getByRole("button", { name: "Leave" }).click();
  await expect(guest.page).toHaveURL(/\/vms$/);
  await expect(guest.page.getByRole("link", { name: vm.name })).toHaveCount(0);
  // Losing the server ended the event stream of the page they left
  // from, which the htmx sse extension logs as an error event.
  for (let i = guest.errors.length - 1; i >= 0; i--) {
    if (guest.errors[i] === "[object Event]") {
      guest.errors.splice(i, 1);
    }
  }
  await guest.page.goto("about:blank");
  await owner.page.reload();
  await expect(card.locator('[data-empty="grants"]')).toBeVisible();

  // Shared again and then removed by the owner, it is no server to the
  // guest.
  await owner.page.getByLabel("Share with").fill(guest.username);
  await owner.page.getByLabel("Permission set").selectOption({ label: pairing });
  await swapPanel(owner.page, owner.page.getByRole("button", { name: "Share", exact: true }));
  await guest.page.goto("/vms/" + vm.id);
  await expect(guest.page.locator("[data-shared-with-you]")).toBeVisible();
  // The guest's web terminal reaches the server, and ends when the
  // owner stops sharing it.
  await guest.page.getByRole("link", { name: "Open web terminal" }).click();
  const state = guest.page.locator("[data-terminal-state]");
  await expect(state).toHaveText("Connected");
  await expect(guest.page.locator("#terminal .xterm-rows")).toContainText("Welcome to the test shell.");
  // The guest's session reloads the owner's panel as it starts, which
  // can take the click with it, so the removal is tried until it took.
  await expect(async () => {
    if (await card.locator('[data-empty="grants"]').isVisible()) {
      return;
    }
    owner.page.once("dialog", (dialog) => dialog.accept());
    await owner.page.getByRole("button", { name: "Stop sharing with " + guest.username }).click({ timeout: 2000 });
    await expect(card.locator('[data-empty="grants"]')).toBeVisible({ timeout: 2000 });
  }).toPass({ timeout: 20_000 });
  await expect(state).not.toHaveText("Connected");
  await guest.page.screenshot({ path: "test-results/screenshots/server-sharing-revoked-terminal.png" });
  answer = await guest.page.goto("/vms/" + vm.id);
  expect(answer.status()).toBe(404);
});
