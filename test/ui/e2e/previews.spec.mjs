// A server's previews (PRD §7.18, §14.3): the card on the server's page
// adds, changes and removes them, and a preview's host signs a browser
// in through the UI without sharing its cookie. The suite's servers have
// no agent, so a preview that lets a request through answers 503.
import { test } from "../join.mjs";
import { expect, attempt, swapPanel } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

test("adding, opening, changing and removing a preview", async ({ join, request, browser }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: attempt("calm-heron") });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");
  await page.goto("/vms/" + vm.id);
  const card = page.locator("[data-previews]");
  await expect(card.locator('[data-empty="previews"]')).toContainText("No previews yet");

  await page.getByLabel("Port", { exact: true }).fill("3000");
  await swapPanel(page, page.getByRole("button", { name: "Add preview" }));
  const port = new URL(page.url()).port;
  const address = `http://3000-${vm.name}-${member.username}.preview.localhost:${port}`;
  const link = card.getByRole("link", { name: address });
  await expect(link).toBeVisible();
  await expect(card.locator("[data-access]")).toHaveText("private");

  // A second preview of the port is refused on the card.
  member.allowStatus(409);
  await page.getByLabel("Port", { exact: true }).fill("3000");
  await swapPanel(page, page.getByRole("button", { name: "Add preview" }));
  await expect(page.locator("#vm-preview-error")).toHaveText(/already has a preview/);
  await page.screenshot({ path: "test-results/screenshots/server-previews.png", fullPage: true });

  // The owner's browser is signed in to the private preview through the
  // UI, and gets a cookie for the preview's host alone.
  const opened = await member.context.newPage();
  let answer = await opened.goto(address + "/app?x=1");
  expect(answer.status()).toBe(503);
  expect(opened.url()).toBe(address + "/app?x=1");
  await expect(opened.locator("p")).toContainText("not connected");
  expect((await member.context.cookies(address)).map((c) => c.name)).toEqual(["tidepool_preview"]);
  await opened.screenshot({ path: "test-results/screenshots/preview-offline.png" });
  await opened.close();

  // A signed-out browser is sent to the UI to sign in.
  const stranger = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  const outside = await stranger.newPage();
  await outside.goto(address);
  expect(new URL(outside.url()).hostname).toBe("127.0.0.1");

  // Made public, it opens for anyone.
  await swapPanel(page, page.getByRole("button", { name: "Make the preview of port 3000 public" }));
  await expect(card.locator("[data-access]")).toHaveText("public");
  answer = await outside.goto(address);
  expect(answer.status()).toBe(503);
  expect(outside.url()).toBe(address + "/");
  await stranger.close();

  page.once("dialog", (dialog) => dialog.accept());
  await swapPanel(page, page.getByRole("button", { name: "Remove the preview of port 3000" }));
  await expect(card.locator('[data-empty="previews"]')).toBeVisible();
});
