// The servers pages (#135): creating a server from the new-server form,
// following its state live on its detail page, stopping, starting and
// terminating it, the home page's cards, the list, and who sees which
// servers. Each test's member has a template of their own (servers.mjs).
import { test } from "../join.mjs";
import { expect, attempt, swapPanel } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected } from "../servers.mjs";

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

  // Stop, then start again.
  await swapPanel(page, page.getByRole("button", { name: "Stop" }));
  await expect(state(page)).toHaveText(/stopping|stopped/);
  await expect(state(page)).toHaveText("stopped", { timeout: 20_000 });
  await swapPanel(page, page.getByRole("button", { name: "Start" }));
  await expect(state(page)).toHaveText("bootstrapping");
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
  await expect(page.locator("#server-cards [data-count]")).toHaveText("1 server");

  // Stop from the card: the card follows it to stopped and offers Start.
  await card.getByRole("button", { name: `Stop ${name}` }).click();
  await expect(card.locator(".state")).toHaveText("stopped", { timeout: 20_000 });
  await expect(card.locator(".chip")).toHaveText(/^stopped /);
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
  await expect(state(page)).toHaveText("terminated", { timeout: 20_000 });
  await expect(page.locator(".server-actions")).toHaveCount(0);

  // A terminated server leaves the list unless asked for.
  await page.goto("/vms");
  await expect(page.locator('[data-empty="servers"]')).toBeVisible();
  await page.getByLabel("State", { exact: true }).selectOption("terminated");
  await expect(page).toHaveURL(/state=terminated/);
  await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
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
