// Sync homes (#57): a sync home server's page shows its card, as the
// write lease holder and, for a second server, read-only with a link to
// the holder; the Account page saves the user's home excludes. The
// uitest build's /test/vms/{id}/sync hook stands in for the agent.
// Screenshots go to test-results/screenshots/.
import { test } from "../join.mjs";
import { expect, attempt } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

// sync does what the server's agent would, as an admin.
async function sync(request, id, data) {
  const answer = await request.post(`/test/vms/${id}/sync`, { form: data });
  expect(answer.status(), await answer.text()).toBe(204);
}

test("a sync home server shows its lease, pushes and errors", async ({ join, request }) => {
  const { member } = await serverMember(join, request, {}, { home: { mode: "sync", excludes: ["node_modules/"] } });
  const { page } = member;
  const first = await createServer(member, { name: attempt("holder") });
  await waitForState(member, first.id, "bootstrapping");
  await sync(request, first.id, { do: "lease" });
  await sync(request, first.id, { do: "restore" });
  await agentConnected(request, first.id);
  await sync(request, first.id, { do: "push" });
  await page.goto("/vms/" + first.id);
  const card = page.locator("[data-sync]");
  await expect(card.getByRole("heading", { name: "Sync home" })).toBeVisible();
  await expect(card.locator("[data-sync-holder]")).toContainText("held by this server");
  await expect(card.locator("[data-sync-role]")).toContainText("holds the write lease");
  await expect(card.locator("[data-sync-pushed] time")).toHaveCount(2);
  await page.screenshot({ path: "test-results/screenshots/server-sync-holder.png", fullPage: true });

  // A second server restores read-only and names the holder.
  const second = await createServer(member, { name: attempt("reader") });
  await waitForState(member, second.id, "bootstrapping");
  await sync(request, second.id, { do: "lease" });
  await sync(request, second.id, { do: "fail", error: "object storage answered 503" });
  await page.goto("/vms/" + second.id);
  const reader = page.locator("[data-sync]");
  await expect(reader.locator("[data-sync-role]")).toContainText("read-only");
  await expect(reader.locator("[data-sync-holder]").getByRole("link")).toHaveAttribute("href", "/vms/" + first.id);
  await expect(reader.locator("[data-sync-error]")).toContainText("answered 503");
  await page.screenshot({ path: "test-results/screenshots/server-sync-reader.png", fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: "test-results/screenshots/server-sync-reader-mobile.png", fullPage: true });
});

test("the Account page saves the user's home excludes", async ({ join }) => {
  const { page, allowStatus } = await join();
  // The refused exclude answers 400.
  allowStatus(400);
  await page.goto("/account");
  const field = page.getByLabel("Home excludes");
  await field.fill("/etc/passwd");
  await page.getByRole("button", { name: "Save profile" }).click();
  await expect(page.locator(".form-error")).toContainText("home excludes");
  await page.getByLabel("Home excludes").fill("node_modules/\n~/.cache/");
  await page.getByRole("button", { name: "Save profile" }).click();
  await expect(page.getByText("Your profile is saved.")).toBeVisible();
  await expect(page.getByLabel("Home excludes")).toHaveValue("node_modules/\n~/.cache/");
  await page.screenshot({ path: "test-results/screenshots/account-home-excludes.png", fullPage: true });
});
