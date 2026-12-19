// Session recording and playback (#44): a shell session recorded through
// the gateway's recording hook (the uitest build's POST
// /test/vms/{id}/session, as an SSH session through the gateway would
// record it) is listed on its server's page and plays in the session
// player, with asciinema-player under the player page's own
// Content-Security-Policy; its .cast downloads, and another developer
// can't see it. The join fixture fails the test on any console error,
// which a CSP violation is.
import { test } from "../join.mjs";
import { expect } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected, recordSession } from "../servers.mjs";

test("a recorded session is listed and plays back", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: "brave-otter" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  const session = await recordSession(member, vm.id);
  expect(session.recording.state).toBe("local");
  expect(session.recording.policy).toBe("output");
  expect(session.end_reason).toBe("exit");

  // The server's page lists it.
  await page.goto("/vms/" + vm.id);
  const card = page.locator("section", { has: page.getByRole("heading", { name: "Sessions" }) });
  const row = card.locator(`[data-session="${session.id}"]`);
  await expect(row).toContainText(member.username);
  await expect(row).toContainText("ssh via gateway");
  await expect(row).toContainText("output");
  await row.getByRole("link", { name: /^Play/ }).click();

  // The player page names who ran it where, and plays it.
  await expect(page).toHaveURL("/sessions/" + session.id);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(`${member.username} on brave-otter`);
  await expect(page.locator(".session-meta")).toContainText("ssh via gateway");
  await expect(page.locator(".session-meta")).toContainText("recording output");
  const player = page.locator("#session-player");
  await expect(player.locator(".ap-player")).toBeVisible();
  await player.locator(".ap-overlay-start, .ap-playback-button").first().click();
  await expect(player.locator(".ap-term")).toContainText("example.com/api", { timeout: 15_000 });
  await expect(player.locator(".ap-term")).toContainText("logout", { timeout: 15_000 });
  // The session's start is a marker on the timeline.
  await expect(player.locator(".ap-marker-container")).toHaveCount(1);
  await expect(player.locator(".ap-marker-container .ap-tooltip")).toHaveText(/ssh session started/);

  // The .cast downloads, an asciicast v2 file.
  const download = page.locator("#session-download");
  await expect(download).toHaveAttribute("href", `/api/recordings/${session.recording.id}.cast`);
  const cast = await member.context.request.get(`/api/recordings/${session.recording.id}.cast`);
  expect(cast.status()).toBe(200);
  expect(cast.headers()["content-type"]).toBe("application/x-asciicast");
  const [header] = (await cast.text()).split("\n");
  expect(JSON.parse(header)).toMatchObject({ version: 2, width: 80, height: 12 });

  // Another developer doesn't see it.
  const other = await join();
  other.allowStatus(404);
  await other.page.goto("/sessions/" + session.id);
  await expect(other.page.getByRole("heading", { name: "No such session" })).toBeVisible();
  expect((await other.context.request.get(`/api/recordings/${session.recording.id}.cast`)).status()).toBe(404);
});
