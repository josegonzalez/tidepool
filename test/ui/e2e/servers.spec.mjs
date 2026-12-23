// The servers pages (#135): creating a server from the new-server form,
// following its state live on its detail page, stopping, starting and
// terminating it, pausing and extending it, the home page's cards, the
// list, and who sees which servers. Each test's member has a template of their own (servers.mjs).
import { test } from "../join.mjs";
import { expect, attempt, swapPanel } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected, reportStep } from "../servers.mjs";

// state is the detail page's state in its header.
const state = (page) => page.locator(".server-title .state");

test("creating a server and following it through its life", async ({ join, request }) => {
  const { member, template } = await serverMember(join, request);
  const { page } = member;
  const name = attempt("brave-otter");

  await page.goto("/vms/new");
  await page.waitForFunction(() => window.Alpine !== undefined);
  await expect(page.getByLabel("Template", { exact: true })).toHaveValue(/.+/);
  await expect(page.getByLabel("Template", { exact: true }).locator("option:checked")).toHaveText(template);
  await expect(page.getByLabel("Region", { exact: true }).locator("option")).toHaveText(["nyc3", "sfo3"]);
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("Region", { exact: true }).selectOption("sfo3");
  await page.getByRole("button", { name: "Create server" }).click();

  // The detail page follows the server live: the provider's create
  // makes it bootstrapping, and its agent connecting makes it running.
  await expect(page).toHaveURL(/\/vms\/[a-z2-7]{26}$/);
  const id = page.url().split("/").pop();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(name);
  await expect(page.locator(".server-meta")).toContainText(`${template} v1 · docker sfo3 · amd64`);
  await expect(state(page)).toHaveText("bootstrapping", { timeout: 20_000 });
  await expect(page.locator(".progress-log")).toContainText("provisioning");
  await expect(page.locator(".progress-active")).toContainText("bootstrapping");
  await expect(page.getByRole("button", { name: "Start" })).toHaveCount(0);
  await agentConnected(request, id);
  await expect(state(page)).toHaveText("running");
  await expect(page.locator("[data-ready]")).toHaveText(/^ready in \d+/);
  await expect(page.locator(".progress-active")).toHaveCount(0);

  // Stop, then start again. The new state leaves out the pressed
  // button, so focus moves to the heading rather than the page.
  const heading = page.getByRole("heading", { level: 1 });
  await swapPanel(page, page.getByRole("button", { name: "Stop" }));
  await expect(state(page)).toHaveText(/stopping|stopped/);
  await expect(heading).toBeFocused();
  await expect(state(page)).toHaveText("stopped", { timeout: 20_000 });
  await swapPanel(page, page.getByRole("button", { name: "Start" }));
  await expect(state(page)).toHaveText("bootstrapping");
  await expect(heading).toBeFocused();
  // A live reload keeps the focus, and the status region says what
  // changed.
  await page.getByRole("button", { name: "Terminate" }).focus();
  await agentConnected(request, id);
  await expect(state(page)).toHaveText("running");
  await expect(page.getByRole("button", { name: "Terminate" })).toBeFocused();
  await expect(page.locator("#vm-status")).toHaveText(new RegExp(`^${name} is running\\.`));

  // The list and the home page's card show it.
  await page.goto("/vms");
  const row = page.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
  await expect(row).toContainText("running");
  await expect(row).toContainText("sfo3");
  await page.goto("/");
  const card = page.getByRole("article", { name });
  await expect(card).toContainText("running");
  await expect(page.locator("#server-cards [data-count]")).toHaveText("1 of 3 servers in use");

  // Stop from the card: the card follows it to stopped and offers Start.
  await card.getByRole("button", { name: `Stop ${name}` }).click();
  await expect(card.locator(".state")).toHaveText("stopped", { timeout: 20_000 });
  await expect(card.locator(".chip").first()).toHaveText(/^stopped /);
  await card.getByRole("button", { name: `Start ${name}` }).click();
  await expect(card.locator(".state")).toHaveText("bootstrapping");

  // Terminate asks first: dismissing it sends nothing, so the one
  // terminate sent is the accepted one's.
  await page.goto("/vms/" + id);
  const terminates = [];
  page.on("request", (req) => {
    if (req.method() === "POST" && req.url().endsWith(`/vms/${id}/terminate`)) {
      terminates.push(req.url());
    }
  });
  page.once("dialog", (dialog) => dialog.dismiss());
  await page.getByRole("button", { name: "Terminate" }).click();
  await expect(state(page)).toHaveText("bootstrapping");
  page.once("dialog", (dialog) => {
    expect(dialog.message()).toBe(`Terminate ${name}? This destroys the server and its disk.`);
    dialog.accept();
  });
  await swapPanel(page, page.getByRole("button", { name: "Terminate" }));
  expect(terminates).toHaveLength(1);
  await expect(heading).toBeFocused();
  await expect(state(page)).toHaveText("terminated", { timeout: 20_000 });
  await expect(page.locator(".server-actions")).toHaveCount(0);

  // A terminated server leaves the list unless asked for.
  await page.goto("/vms");
  await expect(page.locator('[data-empty="servers"]')).toBeVisible();
  await page.getByLabel("State", { exact: true }).selectOption("terminated");
  await expect(page).toHaveURL(/state=terminated/);
  await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
});

test("the cards stay when the session ends", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page, context } = member;
  member.allowStatus(401);
  const vm = await createServer(member, { name: attempt("still-wren") });
  await waitForState(member, vm.id, "bootstrapping");
  const stream = page.waitForResponse((res) => res.url().includes("/ui/vms/stream"));
  await page.goto("/");
  await stream;
  const card = page.getByRole("article", { name: vm.name });
  await expect(card).toContainText("bootstrapping");

  // The session ends while the stream stays open; the next change's
  // reload is refused, and the cards stay as they were.
  await context.clearCookies();
  const reload = page.waitForResponse((res) => res.request().headers()["hx-target"] === "server-cards");
  await agentConnected(request, vm.id);
  expect((await reload).status()).toBe(401);
  await expect(card).toContainText("bootstrapping");
  await expect(page.locator("#server-cards [data-count]")).toHaveText("1 of 3 servers in use");
});

test("a refusal's message stays and focus stays on the page", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: attempt("calm-heron") });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");

  // A refused card action comes home, which starts on its message.
  await page.goto(`/?refused=start&vm=${vm.id}`);
  await expect(page.locator("#home-error")).toBeFocused();
  await expect(page.locator("#home-error")).toHaveText(`${vm.name} couldn't be started in the state it was in.`);

  // On the server's page the message stays through a live reload, and
  // when the reload removes the focused button, focus moves to the
  // heading.
  await page.goto(`/vms/${vm.id}?refused=start`);
  await page.getByRole("button", { name: "Stop" }).focus();
  const stopped = await member.context.request.post(`/api/vms/${vm.id}/stop`);
  expect(stopped.status()).toBe(202);
  await expect(state(page)).toHaveText(/stopping|stopped/);
  await expect(page.getByRole("button", { name: "Stop" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
  await expect(page.getByRole("alert")).toHaveText("The server couldn't be started in the state it was in.");
});

test("a refused create keeps the form", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  member.allowStatus(400, 409);
  await createServer(member, { name: "taken" });
  await page.goto("/vms/new");
  await page.getByLabel("Name", { exact: true }).fill("Not_valid");
  await page.getByRole("button", { name: "Create server" }).click();
  await expect(page.getByRole("alert")).toContainText("The name is not valid");
  await expect(page.getByLabel("Name", { exact: true })).toHaveValue("Not_valid");
  await page.getByLabel("Name", { exact: true }).fill("taken");
  await page.getByRole("button", { name: "Create server" }).click();
  await expect(page.getByRole("alert")).toHaveText(/You already have a server with that name/);
});

test("a developer without templates can't create a server", async ({ join }) => {
  const member = await join();
  await member.page.goto("/vms/new");
  await expect(member.page.locator('[data-empty="templates"]')).toContainText("You may use no templates yet");
  await expect(member.page.getByRole("button", { name: "Create server" })).toHaveCount(0);
});

test("servers are their owner's, and every server is an admin's", async ({ page, join, request }) => {
  const { member } = await serverMember(join, request);
  const vm = await createServer(member, { name: attempt("quick-lynx") });

  // Another developer gets the page for a server that doesn't exist.
  const other = await join();
  other.allowStatus(404);
  await other.page.goto("/vms/" + vm.id);
  await expect(other.page.getByRole("heading", { name: "No such server" })).toBeVisible();
  await other.page.goto("/vms");
  await expect(other.page.locator(`a[href="/vms/${vm.id}"]`)).toHaveCount(0);

  // The admin sees it under All, with its owner, and may act on it.
  await page.goto("/vms?who=all");
  const row = page.getByRole("row").filter({ has: page.locator(`a[href="/vms/${vm.id}"]`) });
  await expect(row).toContainText(member.username);
  await page.goto("/vms");
  await expect(page.locator(`a[href="/vms/${vm.id}"]`)).toHaveCount(0);
  await page.goto("/vms/" + vm.id);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(vm.name);
  await expect(page.getByRole("button", { name: "Terminate" })).toBeVisible();
});

test("the progress log appends lines live", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: attempt("live-otter") });
  await waitForState(member, vm.id, "bootstrapping");
  const stream = page.waitForResponse((res) => res.url().includes(`/api/vms/${vm.id}/stream`));
  await page.goto("/vms/" + vm.id);
  await stream;
  const log = page.locator(".progress-log");
  const lines = log.locator("li");
  await expect(page.locator(".progress-active")).toContainText("bootstrapping");
  const n = await lines.count();
  // A mark on the log shows it isn't swapped for a new one.
  await log.evaluate((el) => el.setAttribute("data-kept", "yes"));
  const terminate = page.getByRole("button", { name: "Terminate" });
  await terminate.focus();

  // The agent's first reading of its plan and a step's line are
  // appended; the lines before the last are done and say how long until
  // the next, and the status region says the last.
  await reportStep(request, vm.id, "sshd", "started");
  await expect(lines).toHaveCount(n + 2);
  await expect(lines.nth(n).locator(".progress-text")).toHaveText("the agent connected and is bootstrapping the server");
  await expect(lines.nth(n + 1)).toHaveClass(/progress-active/);
  await expect(lines.nth(n + 1).locator(".progress-text")).toHaveText("sshd started");
  for (const i of [n - 1, n]) {
    await expect(lines.nth(i)).toHaveClass(/progress-done/);
    await expect(lines.nth(i)).toContainText(/\d+s/);
  }
  await expect(page.locator("#vm-status")).toHaveText("sshd started");

  // A retried attempt is marked as failed, and a long error is said
  // briefly: its first line, cut short.
  const detail = "x".repeat(300) + "\nthe rest of stderr";
  await reportStep(request, vm.id, "sshd", "retrying", detail);
  await expect(lines).toHaveCount(n + 3);
  await expect(lines.nth(n + 2)).toHaveClass(/progress-failed/);
  await expect(lines.nth(n + 2).locator(".visually-hidden")).toHaveText("Failed:");
  const said = await page.locator("#vm-status").textContent();
  expect(said.endsWith("…")).toBe(true);
  expect(Array.from(said)).toHaveLength(160);
  expect(said).not.toContain("the rest of stderr");

  // Nothing was reloaded, and the focus stayed.
  await expect(log).toHaveAttribute("data-kept", "yes");
  await expect(terminate).toBeFocused();

  // A state change reloads the panel, keeping every line once.
  await agentConnected(request, vm.id);
  await expect(state(page)).toHaveText("running");
  await expect(log.locator("li", { hasText: "sshd started" })).toHaveCount(1);
  await expect(page.locator("#vm-status")).toHaveText(new RegExp(`^${vm.name} is running\\.`));
  await expect(terminate).toBeFocused();

  // A line that comes after one with a higher id goes in its place, once.
  const last = Number(await lines.last().getAttribute("data-event"));
  const at = new Date().toISOString();
  await page.evaluate(
    ([last, at]) => {
      for (const id of [last + 20, last + 10, last + 10]) {
        appendLine({ id, at, kind: "provision", detail: "line " + (id - last) });
      }
    },
    [last, at],
  );
  const tail = log.locator("li").filter({ hasText: /line \d+/ });
  await expect(tail).toHaveCount(2);
  await expect(tail.nth(0).locator(".progress-text")).toHaveText("line 10");
  await expect(tail.nth(1).locator(".progress-text")).toHaveText("line 20");
  await expect(log.locator(`li[data-event="${last}"] .progress-after`)).toHaveCount(1);
  await expect(tail.nth(0).locator(".progress-after")).toHaveCount(1);
  await expect(tail.nth(1).locator(".progress-after")).toHaveCount(0);
});

// Pausing, resuming and extending (#51): the timers card's forms swap
// the panel, the card shows the pause and who set it, a refusal says why
// with its form marked, and the home page's card shows the pause.
test("pausing, resuming and extending a server", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  const vm = await createServer(member, { name: attempt("calm-heron") });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");
  await page.goto("/vms/" + vm.id);
  const timers = page.locator("[data-timers]");
  await expect(timers.locator('[data-timer="idle"]')).toHaveText(/left$/);
  await expect(timers.locator('[data-timer="life"]')).toHaveText(/left$/);

  await page.getByLabel("Pause for").fill("2h");
  await swapPanel(page, page.getByRole("button", { name: "Pause", exact: true }));
  const paused = timers.locator("[data-pause]");
  await expect(paused).toContainText("paused until");
  await expect(paused).toContainText(`by ${member.username}`);
  await expect(page.getByRole("button", { name: "Resume timers" })).toBeVisible();
  await expect(page.locator(".progress-log")).toContainText("paused until");

  // A pause past the template's longest is refused, with the form marked.
  member.allowStatus(400);
  await page.getByLabel("Change the pause to").fill("2d");
  await swapPanel(page, page.getByRole("button", { name: "Change pause" }));
  await expect(page.locator("#vm-timer-error")).toHaveText(/longest pause of 1d/);
  await expect(page.getByLabel("Change the pause to")).toHaveAttribute("aria-invalid", "true");

  await page.getByLabel("Extend the lifetime by").fill("3h");
  await swapPanel(page, page.getByRole("button", { name: "Extend", exact: true }));
  await expect(timers).toContainText("(extended by 3h)");
  await expect(timers).toContainText("21h left of the template's 1d in all.");
  await page.screenshot({ path: "test-results/screenshots/server-timers-paused.png", fullPage: true });

  await page.goto("/");
  const card = page.getByRole("article", { name: vm.name });
  await expect(card.locator("[data-pause]")).toContainText(`by ${member.username}`);
  await page.screenshot({ path: "test-results/screenshots/home-paused-card.png", fullPage: true });

  await page.goto("/vms/" + vm.id);
  await swapPanel(page, page.getByRole("button", { name: "Resume timers" }));
  await expect(timers.locator("[data-pause]")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Pause", exact: true })).toBeVisible();
});

// A swap never applies an inline style (#206). htmx settles an element's
// attributes from the one it replaces, and copying a style attribute that
// a script left on the old element (Alpine's x-show, a browser extension,
// a screenshot hiding the caret) is an inline style the policy blocks,
// which the fixture fails the test on. An admin pauses a member's
// bootstrapping server.
test("an admin pauses a bootstrapping server without inline styles", async ({ join, request, page }) => {
  const { member } = await serverMember(join, request);
  const vm = await createServer(member, { name: attempt("bright-wren") });
  await waitForState(member, vm.id, "bootstrapping");
  await page.goto("/vms/" + vm.id);
  await expect(state(page)).toHaveText("bootstrapping");
  const duration = page.getByLabel("Pause for");
  await duration.evaluate((el) => el.style.setProperty("caret-color", "transparent"));
  await expect(duration).toHaveAttribute("style", /caret-color/);
  await duration.fill("2h");
  await swapPanel(page, page.getByRole("button", { name: "Pause", exact: true }));
  await expect(page.locator("[data-timers] [data-pause]")).toContainText("paused until");
  await expect(page.getByLabel("Change the pause to")).not.toHaveAttribute("style");
});
