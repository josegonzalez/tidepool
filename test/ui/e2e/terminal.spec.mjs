// The web terminal (#45): xterm.js over the terminal's WebSocket, which
// takes the gateway's path to the server, so the session is recorded
// like any other (here the uitest build's gateway reaches a tiny line
// shell in the process instead of an instance; commands/uitest_shell.go).
// The page runs under its own Content-Security-Policy, and the join
// fixture fails a test on any console error, which a CSP violation is.
// On a phone the terminal fills the screen above the two-row key bar.
import crypto from "node:crypto";
import { test, memberPassword } from "../join.mjs";
import { expect } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

// paste pastes text into the terminal, as the browser does.
async function paste(page, text) {
  await page.locator(".xterm-helper-textarea").evaluate((el, text) => {
    const data = new DataTransfer();
    data.setData("text/plain", text);
    el.dispatchEvent(new ClipboardEvent("paste", { clipboardData: data, bubbles: true, cancelable: true }));
  }, text);
}

// runningServer makes a running server of a new developer's.
async function runningServer(join, request, options = {}) {
  const { member } = await serverMember(join, request, options);
  const vm = await createServer(member, { name: "brave-otter" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");
  return { member, vm };
}

test("a web terminal reaches the server and is recorded", async ({ join, request }) => {
  const { member, vm } = await runningServer(join, request);
  const { page } = member;
  await page.goto("/vms/" + vm.id);
  await page.getByRole("link", { name: "Open web terminal" }).click();
  await expect(page).toHaveURL(`/vms/${vm.id}/terminal`);

  const screen = page.locator("#terminal .xterm-rows");
  const state = page.locator("[data-terminal-state]");
  await expect(state).toHaveText("Connected");
  await expect(screen).toContainText("Welcome to the test shell.");
  // The key bar is for phones.
  await expect(page.getByRole("toolbar", { name: "Terminal keys" })).toBeHidden();

  await page.locator("#terminal").click();
  await page.keyboard.type("hello");
  await page.keyboard.press("Enter");
  await expect(screen).toContainText("you typed: hello");

  // A paste longer than a message is sent in several, all of it.
  await paste(page, "a".repeat(70_000));
  await page.keyboard.press("Enter");
  await expect(screen).toContainText("you typed 70000 characters", { timeout: 15_000 });
  await expect(state).toHaveText("Connected");

  // The colors follow the system's light or dark.
  const background = () => page.locator("#terminal .xterm-viewport").evaluate((el) => getComputedStyle(el).backgroundColor);
  await page.emulateMedia({ colorScheme: "light" });
  const light = await background();
  await page.emulateMedia({ colorScheme: "dark" });
  await expect.poll(background).not.toBe(light);
  await page.emulateMedia({ colorScheme: "light" });
  await expect.poll(background).toBe(light);

  // The shell exiting ends the session, and Reconnect opens a new one.
  await page.keyboard.type("exit");
  await page.keyboard.press("Enter");
  await expect(state).toHaveText("Session ended: exit 0");
  await expect(page.locator("[data-terminal-announce]")).toHaveText("Session ended: exit 0");
  const reconnect = page.getByRole("button", { name: "Reconnect" });
  await expect(reconnect).toBeVisible();
  await reconnect.click();
  await expect(state).toHaveText("Connected");
  await expect(reconnect).toBeHidden();

  // Both sessions are listed on the server's page as web sessions. The
  // page may say Connected before the session is recorded, so the page is
  // loaded only once the API lists both.
  await expect
    .poll(async () => (await (await member.context.request.get("/api/sessions?server=" + vm.id)).json()).items.length)
    .toBe(2);
  await page.goto("/vms/" + vm.id);
  const card = page.locator("section", { has: page.getByRole("heading", { name: "Sessions" }) });
  await expect(card.locator("[data-session]")).toHaveCount(2);
  await expect(card.locator("[data-session]").first()).toContainText("web via gateway");
});

test("the key bar sends what a phone keyboard lacks", async ({ join, request }) => {
  const { member, vm } = await runningServer(join, request, { viewport: { width: 390, height: 844 } });
  const { page } = member;
  await page.goto(`/vms/${vm.id}/terminal`);
  const screen = page.locator("#terminal .xterm-rows");
  await expect(page.locator("[data-terminal-state]")).toHaveText("Connected");
  await expect(screen).toContainText("Welcome to the test shell.");

  // Two rows of six keys, each at least the touch target's size, under a
  // terminal that takes most of the screen.
  const bar = page.getByRole("toolbar", { name: "Terminal keys" });
  await expect(bar).toBeVisible();
  const keys = bar.getByRole("button");
  await expect(keys).toHaveCount(12);
  const boxes = [];
  for (let i = 0; i < 12; i++) {
    boxes.push(await keys.nth(i).boundingBox());
  }
  for (let i = 0; i < 6; i++) {
    expect(Math.round(boxes[i].y)).toBe(Math.round(boxes[0].y));
    expect(Math.round(boxes[i + 6].y)).toBe(Math.round(boxes[6].y));
    expect(boxes[i].height).toBeGreaterThanOrEqual(44);
  }
  expect(boxes[6].y).toBeGreaterThan(boxes[0].y);
  const term = await page.locator("#terminal").boundingBox();
  expect(term.height).toBeGreaterThan(844 / 2);
  expect(boxes[11].y + boxes[11].height).toBeLessThanOrEqual(844);

  await page.locator("#terminal").click();
  // Ctrl applies to the next key typed, and shows it's on until then.
  const ctrl = bar.getByRole("button", { name: "Control" });
  await ctrl.click();
  await expect(ctrl).toHaveAttribute("aria-pressed", "true");
  await page.keyboard.type("c");
  await expect(ctrl).toHaveAttribute("aria-pressed", "false");
  await expect(screen).toContainText("^C");
  // Alt sends Escape before the key.
  await bar.getByRole("button", { name: "Alt" }).click();
  await page.keyboard.type("x");
  await expect(screen).toContainText("^C^[x");
  for (const name of ["Tilde", "Slash", "Pipe"]) {
    await bar.getByRole("button", { name, exact: true }).click();
  }
  await expect(screen).toContainText("~/|");
  await bar.getByRole("button", { name: "Up arrow" }).click();
  await bar.getByRole("button", { name: "Tab" }).click();
  await bar.getByRole("button", { name: "Escape" }).click();
  await expect(screen).toContainText("~/|^[[A^I^[");
  // Ctrl and Alt together modify an arrow as xterm does.
  await ctrl.click();
  await bar.getByRole("button", { name: "Alt" }).click();
  await bar.getByRole("button", { name: "Up arrow" }).click();
  await expect(screen).toContainText("^[[1;7A");
  // A paste is never modified, and the modifier waits for a key.
  await ctrl.click();
  await paste(page, "pasted");
  await expect(screen).toContainText("^[[1;7Apasted");
  await expect(ctrl).toHaveAttribute("aria-pressed", "true");
  await page.keyboard.type("d");
  await expect(screen).toContainText("pasted^D");

  // Hide keyboard takes the focus off the terminal.
  await expect(page.locator(".xterm-helper-textarea")).toBeFocused();
  await bar.getByRole("button", { name: "Hide keyboard" }).click();
  await expect(page.locator(".xterm-helper-textarea")).not.toBeFocused();
});

test.describe("another user's server", () => {
  // The admin's page is refused with 403, which the browser logs.
  test.use({ expectedErrors: [/status of 403/] });

  test("only the owner gets a terminal", async ({ join, request, page }) => {
    const { vm } = await runningServer(join, request);
    // The admin sees the server, without the button, and the terminal page
    // says why.
    await page.goto("/vms/" + vm.id);
    await expect(page.getByRole("heading", { name: "brave-otter" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Open web terminal" })).toHaveCount(0);
    const answer = await page.goto(`/vms/${vm.id}/terminal`);
    expect(answer.status()).toBe(403);
    await expect(page.getByText("You can open a terminal only on your own servers and on those shared with you to connect to.")).toBeVisible();
    // The WebSocket refuses the admin too, and another origin's request.
    const origin = new URL(page.url()).origin;
    let ws = await request.get(`/api/vms/${vm.id}/terminal`, { headers: { Origin: origin } });
    expect(ws.status()).toBe(403);
    expect((await ws.json()).error.code).toBe("forbidden");
    ws = await request.get(`/api/vms/${vm.id}/terminal`, { headers: { Origin: "https://evil.example" } });
    expect(ws.status()).toBe(403);
    expect((await ws.json()).error.code).toBe("cross_origin");
  });
});

test("a devcontainer server offers a host shell to who may open one", async ({ join, request }) => {
  const { member } = await serverMember(join, request, {}, { devcontainers: true });
  const vm = await createServer(member, { name: "boxed", repo: "https://example.com/acme/web.git" });
  await waitForState(member, vm.id, "bootstrapping");
  await agentConnected(request, vm.id);
  await waitForState(member, vm.id, "running");
  const { page } = member;
  // Without host_shell the server page doesn't offer it, and the
  // gateway refuses it.
  await page.goto("/vms/" + vm.id);
  await expect(page.getByRole("link", { name: "Open web terminal" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open host shell" })).toHaveCount(0);
  await page.goto(`/vms/${vm.id}/terminal?host=true`);
  await expect(page.locator("#terminal .xterm-rows")).toContainText("needs the host_shell permission");

  const answer = await request.post("/api/admin/permission-sets", {
    data: { name: "host shell " + vm.id, permissions: { host_shell: true } },
  });
  expect(answer.status()).toBe(201);
  const set = await answer.json();
  const me = await (await member.context.request.get("/api/me")).json();
  await page.goto("about:blank");
  expect((await request.put(`/api/users/${me.id}/permission-sets/${set.id}`)).ok()).toBe(true);

  await page.goto("/vms/" + vm.id);
  await expect(page.getByRole("link", { name: "Open host shell" })).toBeVisible();
  await page.locator(".server-head").screenshot({ path: "test-results/screenshots/host-shell-server.png" });
  await page.getByRole("link", { name: "Open host shell" }).click();
  await expect(page).toHaveURL(`/vms/${vm.id}/terminal?host=true`);
  await expect(page).toHaveTitle(/boxed host shell/);
  await expect(page.locator("[data-terminal-state]")).toHaveText("Connected");
  await expect(page.locator("#terminal .xterm-rows")).toContainText("Welcome to the test shell.");
  await page.screenshot({ path: "test-results/screenshots/host-shell-terminal.png" });
});

// A registered host (§7.35.9): the login is picked on the page, which waits
// for a click when the visit didn't come from Tidepool, and the terminal
// ends, saying why, once its login is taken away.
test("a web terminal reaches a registered host as the login picked", async ({ join, request }) => {
  const suffix = crypto.randomBytes(4).toString("hex");
  const labels = { "ui-test": suffix };
  let answer = await request.post("/api/admin/host-profiles", { data: { name: "web-" + suffix, spec: {} } });
  expect(answer.status()).toBe(201);
  answer = await request.post("/api/hosts", {
    data: { name: "db-" + suffix, address: "192.0.2.10", profile: "web-" + suffix, labels },
  });
  expect(answer.status()).toBe(201);
  const { host } = await answer.json();
  answer = await request.post("/api/admin/permission-sets", {
    data: { name: "hosts " + suffix, permissions: { host_logins: [{ labels, logins: ["deploy", "ubuntu"] }] } },
  });
  expect(answer.status()).toBe(201);
  const set = await answer.json();
  const member = await join();
  const { page } = member;
  const me = await (await member.context.request.get("/api/me")).json();
  await page.goto("about:blank");
  expect((await request.put(`/api/users/${me.id}/permission-sets/${set.id}`)).ok()).toBe(true);

  // Two logins: the page asks, and the one picked connects at once.
  const screen = page.locator("#terminal .xterm-rows");
  const state = page.locator("[data-terminal-state]");
  await page.goto(`/hosts/${host.id}/terminal`);
  await expect(page.getByRole("heading", { name: `Connect to ${host.name}` })).toBeVisible();
  await page.screenshot({ path: "test-results/screenshots/host-terminal-logins.png" });
  await page.getByRole("button", { name: "deploy" }).click();

  // The host's key waits for an admin the first time; the terminal says so.
  await expect(state).toHaveText("Session ended: exit 1");
  await expect(screen).toContainText("tidepool: ");
  const { items } = await (await request.get(`/api/hosts/${host.id}/host-keys`)).json();
  expect(items).toHaveLength(1);
  answer = await request.post(`/api/admin/hosts/${host.id}/host-keys/${items[0].id}/accept`, {
    data: { fingerprints: [items[0].fingerprint] },
  });
  expect(answer.status()).toBe(200);
  await page.getByRole("button", { name: "Reconnect" }).click();
  await expect(state).toHaveText("Connected");
  await expect(screen).toContainText("deploy@web");

  // A link from elsewhere shows where it leads and waits.
  await page.goto(`/hosts/${host.id}/terminal?login=ubuntu`);
  const connect = page.getByRole("button", { name: "Connect", exact: true });
  await expect(connect).toBeVisible();
  await expect(page.locator("[data-terminal-page]")).toBeHidden();
  await expect(page.locator("#terminal .xterm")).toHaveCount(0);
  await page.screenshot({ path: "test-results/screenshots/host-terminal-connect.png" });
  await connect.click();
  await expect(state).toHaveText("Connected");
  await expect(screen).toContainText("ubuntu@web");
  await page.locator("#terminal").click();
  await page.keyboard.type("hello");
  await page.keyboard.press("Enter");
  await expect(screen).toContainText("you typed: hello");
  await page.screenshot({ path: "test-results/screenshots/host-terminal.png" });

  // A link a program writes there opens only after a question, and one to
  // Tidepool never.
  const asked = [];
  page.on("dialog", (d) => {
    asked.push(`${d.type()} ${d.message()}`);
    return d.dismiss();
  });
  for (const [i, to] of [page.url(), "https://example.com/x"].entries()) {
    await page.locator("#terminal").click();
    await page.keyboard.type("link " + to);
    await page.keyboard.press("Enter");
    const link = screen.locator("span", { hasText: /^a\slink/ }).nth(i);
    await expect(link).toBeVisible();
    const box = await link.boundingBox();
    await expect
      .poll(async () => {
        await page.mouse.move(box.x + 20, box.y + 40);
        await page.mouse.move(box.x + 20, box.y + box.height / 2, { steps: 3 });
        await page.mouse.click(box.x + 20, box.y + box.height / 2);
        return asked.length;
      })
      .toBeGreaterThan(i);
    expect(asked.at(-1)).toContain(i === 0 ? "alert This link leads to Tidepool itself" : "confirm Do you want to open this link?");
  }
  expect(member.context.pages()).toHaveLength(1);

  // Somebody signed out who follows such a link is asked too, after they
  // signed in, at the size a finger needs.
  await member.context.clearCookies();
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto(`/hosts/${host.id}/terminal?login=ubuntu`);
  await page.getByLabel("Username").fill(member.username);
  await page.getByLabel("Password").fill(memberPassword);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(connect).toBeVisible();
  await expect(page.locator("[data-terminal-page]")).toBeHidden();
  const other = page.getByRole("link", { name: "Use another login" });
  expect((await other.first().boundingBox()).height).toBeGreaterThanOrEqual(44);
  await connect.click();
  await expect(state).toHaveText("Connected");
  expect((await other.boundingBox()).height).toBeGreaterThanOrEqual(44);

  answer = await request.post(`/api/admin/host-profiles/${host.profile_id}/versions`, { data: { spec: { standing_access: false } } });
  expect(answer.status()).toBe(201);
  await expect(screen).toContainText("you no longer have the login");
  await expect(state).toHaveText("Session ended");
  await page.getByRole("button", { name: "Reconnect" }).click();
  await expect(screen).toContainText("allows no standing access");
  await expect(state).toHaveText("Session ended: exit 1");
});
