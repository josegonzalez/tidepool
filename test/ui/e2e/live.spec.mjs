// Live view and join approvals (#65): a developer's web terminal session
// is live on their server's page, which they watch from another tab
// without being asked, and which the admin joins read-write once the
// developer accepts on the server's page, open already, which the
// server's stream brings the request to. The live page is xterm.js over
// the live WebSocket, under the terminal's Content-Security-Policy; the
// join fixture fails the test on any console error. Screenshots go to
// test-results/screenshots/.
import { test } from "../join.mjs";
import { expect } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

test("a live session is watched, and joined once its user accepts", async ({ join, request, page }) => {
  const { member } = await serverMember(join, request);
  const vm = await createServer(member, { name: "brave-otter" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");

  const owner = member.page;
  await owner.goto(`/vms/${vm.id}/terminal`);
  const ownerScreen = owner.locator("#terminal .xterm-rows");
  await expect(owner.locator("[data-terminal-state]")).toHaveText("Connected");
  await expect(ownerScreen).toContainText("Welcome to the test shell.");
  await owner.locator("#terminal").click();
  await owner.keyboard.type("hello");
  await owner.keyboard.press("Enter");
  await expect(ownerScreen).toContainText("you typed: hello");

  // The owner watches from another tab, without being asked; the output
  // so far is replayed.
  const tab = await member.context.newPage();
  await tab.goto(`/vms/${vm.id}`);
  const watch = tab.locator("[data-watch]").first();
  await expect(watch).toBeVisible();
  await expect(tab.locator("[data-join]").first()).toBeVisible();
  await watch.click();
  await expect(tab).toHaveURL(/\/sessions\/[a-z2-7]{26}\/live$/);
  const sessionPath = new URL(tab.url()).pathname.replace(/\/live$/, "");
  const liveScreen = tab.locator("#live-terminal .xterm-rows");
  await expect(tab.locator("[data-terminal-state]")).toHaveText(`Watching ${member.username} on brave-otter (view-only)`);
  await expect(liveScreen).toContainText("you typed: hello");
  await expect(ownerScreen).toContainText(`tidepool: ${member.username} joined this session (view-only)`);
  await owner.keyboard.type("again");
  await owner.keyboard.press("Enter");
  await expect(liveScreen).toContainText("you typed: again");
  await tab.screenshot({ path: "test-results/screenshots/live-watch.png" });
  await tab.close();
  await expect(ownerScreen).toContainText(`tidepool: ${member.username} left this session`);

  // The owner has the server's page open, with no request yet.
  const card = await member.context.newPage();
  await card.goto(`/vms/${vm.id}`);
  await expect(card.locator("[data-watch]").first()).toBeVisible();
  await expect(card.locator("[data-join-request]")).toHaveCount(0);

  // The admin asks to join read-write from the session's page and waits.
  await page.goto(sessionPath);
  await page.locator("[data-join]").click();
  await expect(page.locator("[data-terminal-state]")).toContainText(`waiting for ${member.username} to accept`);
  await expect(ownerScreen).toContainText("wants to join this session read-write; press Ctrl-] then y");

  // The server's stream brings the request onto the open page, where
  // the owner accepts it.
  const request_ = card.locator("[data-join-request]");
  await expect(request_).toContainText("wants to join your session read-write.");
  await card.screenshot({ path: "test-results/screenshots/live-join-request.png", fullPage: true });
  await request_.getByRole("button", { name: /^Accept/ }).click();
  await expect(card).toHaveURL(`/vms/${vm.id}`);
  await expect(card.locator("[data-join-request]")).toHaveCount(0);

  await expect(page.locator("[data-terminal-state]")).toHaveText(`Watching ${member.username} on brave-otter (read-write)`);
  await expect(ownerScreen).toContainText("joined this session (read-write)");
  await page.locator("#live-terminal").click();
  await page.keyboard.type("from the admin");
  await page.keyboard.press("Enter");
  await expect(ownerScreen).toContainText("you typed: from the admin");
  await expect(page.locator("#live-terminal .xterm-rows")).toContainText("you typed: from the admin");
  await page.screenshot({ path: "test-results/screenshots/live-join.png" });

  // The session ending ends the watch.
  await owner.locator("#terminal").click();
  await owner.keyboard.type("exit");
  await owner.keyboard.press("Enter");
  await expect(page.locator("[data-terminal-state]")).toHaveText("Ended: the session ended");
});
