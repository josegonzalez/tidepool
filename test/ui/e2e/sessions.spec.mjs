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

// Session limits and forwarding (#47): a port forward is kept as
// metadata only, with its direction and address, and names why the
// gateway ended it.
test("a forwarded channel is listed as metadata", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: "calm-heron" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  const answer = await member.context.request.post(`/test/vms/${vm.id}/session?kind=forward`);
  expect(answer.status()).toBe(204);
  const list = await (await member.context.request.get("/api/sessions?server=" + vm.id)).json();
  const session = list.items[0];
  expect(session).toMatchObject({ kind: "forward", command: "direct-tcpip localhost:5432", end_reason: "max_duration",
    bytes_in: 5, bytes_out: 4 });
  expect(session.recording).toBeUndefined();

  await page.goto("/vms/" + vm.id);
  const row = page.locator(`[data-session="${session.id}"]`);
  await expect(row).toContainText("forward via gateway");
  await expect(row).toContainText("direct-tcpip localhost:5432");
  await page.locator("section", { has: page.getByRole("heading", { name: "Sessions" }) })
    .screenshot({ path: "test-results/screenshots/sessions-forward.png" });
  await row.getByRole("link", { name: /^Details/ }).click();
  await expect(page.locator(".session-meta")).toContainText("it reached the longest a session may last");
});

// File transfer metadata (#169): an sftp session lists the files it
// moved, with their direction, size and outcome, in place of the player.
test("a file transfer lists its files", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: "calm-heron" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  const session = await recordSession(member, vm.id, "sftp");
  expect(session.kind).toBe("sftp");
  expect(session.transfer).toMatchObject({ protocol: "sftp", incomplete: false, files_omitted: 0 });
  expect(session.recording).toBeUndefined();
  const detail = await (await member.context.request.get("/api/sessions/" + session.id)).json();
  expect(detail.transfer.files.map((f) => [f.path, f.direction, f.outcome])).toEqual([
    ["/home/dev/notes.txt", "upload", "complete"],
    ["/var/log/app.log", "download", "partial"],
    ["/etc/shadow", "download", "failed"],
  ]);

  await page.goto("/sessions/" + session.id);
  await expect(page.locator(".session-meta")).toContainText("sftp via gateway");
  await expect(page.locator("#session-player")).toHaveCount(0);
  const files = page.locator("section", { has: page.getByRole("heading", { name: "Files" }) });
  await expect(files).toContainText("kept as metadata only");
  const rows = files.locator("tbody tr");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("/home/dev/notes.txt");
  await expect(rows.nth(0)).toContainText("upload");
  await expect(rows.nth(0)).toContainText("18 B");
  await expect(rows.nth(0)).toContainText("complete");
  await expect(rows.nth(2)).toContainText("Permission denied");
});

// Recording search (#63): a recorded session is indexed when it ends,
// found on the Sessions page by its output with the matched words
// marked, and its match opens the player with the search filled in,
// where search in the session finds other words. The recording is short,
// so its text is one chunk and each search matches it once.
test("a recording is searched by its text", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: "brave-otter" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  const session = await recordSession(member, vm.id);
  // The index job runs once the session has ended.
  await expect.poll(async () => {
    const found = await (await member.context.request.get("/api/sessions?q=example.com")).json();
    return found.items.some((s) => s.id === session.id && s.search && s.search.matches.length > 0);
  }, { timeout: 15_000 }).toBe(true);

  await page.goto("/sessions");
  await page.getByLabel("Query").fill('"example.com/api" kind:ssh');
  await page.getByRole("button", { name: "Search" }).click();
  const found = page.locator(`[data-session="${session.id}"]`);
  await expect(found).toContainText(`${member.username} on brave-otter`);
  await expect(found.locator("mark")).toHaveText(["example.com/api"]);
  await expect(found.locator("[data-match]")).toHaveCount(1);
  await page.locator(".sessions-panel").screenshot({ path: "test-results/screenshots/sessions-search.png" });

  await found.locator("[data-match] a").first().click();
  await expect(page).toHaveURL(new RegExp(`/sessions/${session.id}\\?q=`));
  const search = page.locator("#session-search");
  const box = search.getByRole("searchbox");
  await expect(box).toHaveValue('"example.com/api" kind:ssh');
  await expect(search.locator("[data-count]")).toHaveText("1 of 1");
  await expect(search.locator("[data-next]")).toBeDisabled();
  await expect(page.locator("[data-snippet] mark").first()).toBeVisible();
  await box.fill("logout");
  await box.press("Enter");
  await expect(search.locator("[data-count]")).toHaveText("1 of 1");
  await expect(page.locator("[data-snippet] mark")).toHaveText("logout");
  await page.locator(".session-panel").screenshot({ path: "test-results/screenshots/session-search.png" });
  await box.fill("nothing-like-this");
  await box.press("Enter");
  await expect(search.locator("[data-count]")).toHaveText("No matches");
});
