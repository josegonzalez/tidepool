// The admin pages (#28): users, invites, groups, permission sets and the
// audit log, as the signed-in admin. Each test makes its own users,
// groups and sets with names of its own, so tests running at the same
// time never touch each other's.
import crypto from "node:crypto";
import { swapPanel } from "../fixtures.mjs";
import { test, expect } from "../join.mjs";

// Forms the server refuses answer with the page and a 4xx status, which
// the browser notes in the console.
test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 4\d\d /] });

const unique = (prefix) => prefix + "-" + crypto.randomBytes(4).toString("hex");

// userID finds a user's id through the API, which pages by name.
async function userID(request, username) {
  let cursor = "";
  for (;;) {
    const answer = await request.get("/api/users?limit=200" + (cursor ? "&cursor=" + cursor : ""));
    expect(answer.status()).toBe(200);
    const page = await answer.json();
    const found = page.items.find((u) => u.username === username);
    if (found) {
      return found.id;
    }
    if (!page.next_cursor) {
      throw new Error("no user " + username);
    }
    cursor = page.next_cursor;
  }
}

test("the sidebar leads to every admin page", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Admin" }).click();
  await expect(page).toHaveURL(/\/admin\/users$/);
  await expect(page).toHaveTitle("Users · Tidepool");
  const sidebar = page.getByRole("navigation", { name: "Admin" });
  await expect(sidebar.getByRole("link")).toHaveText(["Users", "Invites", "Groups", "Permission sets", "Templates", "Host profiles", "Providers", "Secret stores", "Warm pools", "Fleet", "Needs attention", "Keys", "Audit log"]);
  for (const [label, path, heading] of [
    ["Invites", "/admin/invites", "Invites"],
    ["Groups", "/admin/groups", "Groups"],
    ["Permission sets", "/admin/permission-sets", "Permission sets"],
    ["Host profiles", "/admin/host-profiles", "Host profiles"],
    ["Providers", "/admin/providers", "Providers"],
    ["Secret stores", "/admin/secret-stores", "Secret stores"],
    ["Warm pools", "/admin/pools", "Warm pools"],
    ["Fleet", "/admin/fleet", "Fleet"],
    ["Needs attention", "/admin/needs-attention", "Needs attention"],
    ["Keys", "/admin/keys", "Keys"],
    ["Audit log", "/admin/audit", "Audit log"],
    ["Users", "/admin/users", "Users"],
  ]) {
    await sidebar.getByRole("link", { name: label }).click();
    await expect(page).toHaveURL(new RegExp(path + "$"));
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(heading);
    await expect(sidebar.getByRole("link", { name: label })).toHaveAttribute("aria-current", "page");
  }
  await expect(page.getByRole("link", { name: "admin", exact: true })).toBeVisible();
  // The template pages (#30) share the sidebar.
  await sidebar.getByRole("link", { name: "Templates" }).click();
  await expect(page).toHaveURL(/\/admin\/templates$/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Templates");
  await expect(sidebar.getByRole("link", { name: "Templates" })).toHaveAttribute("aria-current", "page");
  await page.getByRole("link", { name: "New template" }).click();
  await expect(sidebar.getByRole("link", { name: "Templates" })).toHaveAttribute("aria-current", "true");
});

test("on a phone the sidebar is a menu button", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/admin/groups");
  const toggle = page.getByRole("button", { name: /Admin\s*Groups/ });
  const sidebar = page.getByRole("navigation", { name: "Admin" });
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(sidebar).toBeHidden();
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(sidebar.getByRole("link", { name: "Groups" })).toHaveAttribute("aria-current", "page");
  const box = await sidebar.getByRole("link", { name: "Audit log" }).boundingBox();
  expect(box.height).toBeGreaterThanOrEqual(44);
  await page.keyboard.press("Escape");
  await expect(sidebar).toBeHidden();
  await expect(toggle).toBeFocused();
  await toggle.click();
  await sidebar.getByRole("link", { name: "Audit log" }).click();
  await expect(page).toHaveURL(/\/admin\/audit$/);
});

test.describe("without JavaScript", () => {
  test.use({ javaScriptEnabled: false, viewport: { width: 390, height: 844 } });
  test("the sidebar's links show on a phone", async ({ page }) => {
    await page.goto("/admin/groups");
    const sidebar = page.getByRole("navigation", { name: "Admin" });
    await expect(sidebar.getByRole("link", { name: "Audit log" })).toBeVisible();
    await expect(page.locator(".admin-nav-toggle")).toBeHidden();
  });
});

test("developers get no admin pages", async ({ join }) => {
  const { page, allowStatus } = await join();
  allowStatus(403);
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Activity", "Servers", "Jobs", "Sessions", "Hosts", "Access"]);
  const answer = await page.goto("/admin/users");
  expect(answer.status()).toBe(403);
});

test("a user's role, state, permission sets and tokens", async ({ page, request, join }) => {
  const member = await join();
  // Changing a member ends their event streams, which the feed notes in
  // the console: wait on a page without one.
  await member.page.goto("/account");
  member.allowStatus(401);
  const id = await userID(request, member.username);
  await page.goto("/admin/users/" + id);
  await expect(page).toHaveTitle(member.username + " · Tidepool");
  await expect(page.getByRole("navigation", { name: "Breadcrumb" }).getByRole("link", { name: "Users" })).toBeVisible();

  // Role. Both saves say the same thing, so each waits for its own
  // answer.
  const saveRole = page.getByRole("button", { name: "Save role" });
  await page.getByLabel(/^Admin can do everything/).check();
  await swapPanel(page, saveRole);
  await expect(page.getByRole("status")).toHaveText("The role is saved.");
  await expect(page.getByRole("status")).toBeFocused();
  await expect(page.getByLabel(/^Admin can do everything/)).toBeChecked();
  await page.getByLabel(/^Developer/).check();
  await swapPanel(page, saveRole);
  await expect(page.getByRole("status")).toHaveText("The role is saved.");

  // Permission sets.
  await page.getByLabel("Assign a set").selectOption({ label: "viewer" });
  await page.getByRole("button", { name: "Assign", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("The permission set is assigned.");
  await expect(page.getByText("view_sessions, join_read")).toBeVisible();
  await page.getByRole("button", { name: "Unassign viewer" }).click();
  await expect(page.getByRole("status")).toHaveText("The permission set is no longer assigned.");

  // A token for them, shown once.
  await expect(page.getByRole("radio", { name: /^admin/ })).toHaveCount(0);
  await page.getByLabel("Name").fill("ci deploy");
  await page.getByLabel(/^vm_control/).check();
  await page.getByLabel("Expires in").fill("7");
  await page.getByRole("button", { name: "Create token" }).click();
  await expect(page.getByRole("status")).toHaveText("Made the token ci deploy.");
  await expect(page.locator("#new-token-value")).toHaveText(/^tp_[0-9a-f]{48}$/);
  const row = page.getByRole("row", { name: /ci deploy/ });
  await expect(row).toContainText("made by an admin");
  await expect(row).toContainText("vm_control");
  page.once("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: "Revoke the token ci deploy" }).click();
  await expect(page.getByRole("status")).toHaveText(/^The token is revoked/);
  await expect(page.getByText("No API tokens.")).toBeVisible();

  // Disable, which signs them out, and enable.
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Disable " + member.username }).click();
  await expect(page.getByRole("status")).toHaveText(/^The user is disabled/);
  await expect(page.getByText("disabled", { exact: true }).first()).toBeVisible();
  await member.page.reload();
  await expect(member.page).toHaveURL(/\/login/);
  await page.getByRole("button", { name: "Enable " + member.username }).click();
  await expect(page.getByRole("status")).toHaveText("The user is enabled again.");
});

test("invites are made with a link shown once, and revoked", async ({ page }) => {
  await page.goto("/admin/invites");
  await page.getByRole("radio", { name: "Admin" }).check();
  await page.getByLabel("Expires in").fill("2");
  await page.getByRole("button", { name: "Create invite" }).click();
  await expect(page.getByRole("status")).toHaveText(/^Made an invite for the admin role/);
  const link = page.locator("#new-invite-link");
  await expect(link).toHaveText(/\/invite\?token=tpi_/);
  await expect(page.getByRole("button", { name: "Copy" })).toBeVisible();
  const token = new URL(await link.textContent()).searchParams.get("token");
  expect(token).toMatch(/^tpi_/);

  // Its row is the newest pending invite: revoke it.
  const revoke = page.getByRole("button", { name: /^Revoke the admin invite made .* by admin$/ }).first();
  page.once("dialog", (dialog) => dialog.accept());
  await revoke.click();
  await expect(page.getByRole("status")).toHaveText("The invite is revoked; its link no longer works.");
  // The link no longer works.
  const answer = await page.request.post("/api/invites/accept", { data: { token, username: unique("late"), password: "a long enough password" } });
  expect(answer.status()).toBe(404);
});

test("groups get members and permission sets, and are deleted", async ({ page, join }) => {
  const member = await join();
  // Changing a member ends their event streams, which the feed notes in
  // the console: wait on a page without one.
  await member.page.goto("/account");
  const name = unique("group");
  await page.goto("/admin/groups");
  await page.getByLabel("Name").fill(name);
  await page.getByLabel("Description").fill("A group of tests");
  await page.getByRole("button", { name: "Make group" }).click();
  await expect(page.getByRole("status")).toHaveText(/^The group is made/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(name);

  await page.getByLabel("Add a member").fill("no-such-user");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("No user has that username.");
  await expect(page.getByLabel("Add a member")).toHaveValue("no-such-user");
  await page.getByLabel("Add a member").fill(member.username);
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("The member is added.");
  await expect(page.getByRole("row", { name: new RegExp(member.username) })).toBeVisible();

  await page.getByLabel("Assign a set").selectOption({ label: "co-owner" });
  await page.getByRole("button", { name: "Assign", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("The permission set is assigned.");

  await page.getByLabel("Proxy group").fill(name + "-proxy");
  await page.getByRole("button", { name: "Save group" }).click();
  await expect(page.getByRole("status")).toHaveText("The group is saved.");

  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Remove " + member.username }).click();
  await expect(page.getByRole("status")).toHaveText("The member is removed.");

  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete group" }).click();
  await expect(page).toHaveURL(/\/admin\/groups\?deleted=1$/);
  await expect(page.getByRole("status")).toHaveText(/^The group is deleted/);
  await expect(page.getByRole("link", { name, exact: true })).toHaveCount(0);
});

test("permission sets are edited, assigned and deleted", async ({ page, join }) => {
  const member = await join();
  // Changing a member ends their event streams, which the feed notes in
  // the console: wait on a page without one.
  await member.page.goto("/account");
  const name = unique("set");
  await page.goto("/admin/permission-sets");
  await expect(page.getByRole("row", { name: /co-owner/ })).toBeVisible();
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: "Make permission set" }).click();
  await expect(page.getByRole("status")).toHaveText(/^The permission set is made/);

  await page.getByRole("group", { name: "Templates" }).getByLabel("Any template").check();
  await page.getByLabel("Connect").check();
  await page.getByLabel("Pause").check();
  await page.getByLabel("Watch").selectOption("shared");
  await page.getByLabel("Port forwarding").check();
  await page.getByLabel("Host rules").fill("host_logins:\n  - labels: { env: prod }\n    logins: [deploy]\n  - nope");
  await page.getByRole("button", { name: "Save permission set" }).click();
  await expect(page.getByRole("alert")).toHaveText(/^The host rules must be YAML or JSON/);
  await expect(page.getByLabel("Host rules")).toHaveValue(/- nope$/);
  await expect(page.getByLabel("Pause")).toBeChecked();
  await page.getByLabel("Host rules").fill("host_logins:\n  - labels: { env: prod }\n    logins: [deploy]\n");
  await page.getByRole("button", { name: "Save permission set" }).click();
  await expect(page.getByRole("status")).toHaveText("The permission set is saved.");
  await expect(page.getByRole("group", { name: "Templates" }).getByLabel("Any template")).toBeChecked();
  await expect(page.getByLabel("Host rules")).toHaveValue(/logins:\s*\n\s*- deploy/);

  await page.getByLabel("Assign to a user").fill(member.username);
  await page.getByRole("button", { name: "Assign", exact: true }).first().click();
  await expect(page.getByRole("status")).toHaveText("The permission set is assigned.");
  await expect(page.getByRole("row", { name: new RegExp(member.username) })).toContainText("User");
  await page.getByRole("button", { name: "Unassign from " + member.username }).click();
  await expect(page.getByRole("status")).toHaveText("The permission set is no longer assigned.");

  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete permission set" }).click();
  await expect(page).toHaveURL(/\/admin\/permission-sets\?deleted=1$/);
  await expect(page.getByRole("link", { name, exact: true })).toHaveCount(0);
});

test("the audit log is searched, exported and purged", async ({ page, request }) => {
  // Three entries of our own: a group made, changed and deleted.
  const name = unique("audited");
  const made = await request.post("/api/admin/groups", { data: { name } });
  expect(made.status()).toBe(201);
  const { id } = await made.json();
  expect((await request.patch("/api/admin/groups/" + id, { data: { description: "changed" } })).status()).toBe(200);
  expect((await request.delete("/api/admin/groups/" + id)).status()).toBe(204);

  await page.goto("/admin/audit");
  await page.getByLabel("Query").fill("target:" + name);
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page).toHaveURL(new RegExp("q=target%3A" + name));
  const rows = page.locator("[data-entry]");
  await expect(rows).toHaveCount(3);
  await expect(rows.first()).toContainText("group.delete");
  await rows.first().getByText("Show").click();
  await expect(rows.first().locator(".details-json")).toBeVisible();
  await expect(page.getByRole("link", { name: "Export CSV" })).toHaveAttribute("href", "/api/admin/audit/export?q=target%3A" + name);

  await page.getByLabel("Query").fill("target:(");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page.getByRole("alert")).toHaveText(/^The query is invalid at column/);

  await page.getByLabel("Query").fill("target:" + name);
  await page.getByRole("button", { name: "Search" }).click();
  await page.getByLabel("Reason").fill("test clean-up");
  await page.getByRole("button", { name: "Count matching entries" }).click();
  await expect(page.locator(".purge-count")).toHaveText("3 entries match.");
  await page.getByRole("button", { name: "Delete 3 entries" }).click();
  await expect(page.getByRole("alert")).toHaveText('Type "purge" to confirm.');
  await page.getByLabel("Confirm").fill("purge");
  await page.getByRole("button", { name: "Delete 3 entries" }).click();
  await expect(page.getByRole("status")).toHaveText("Deleted 3 audit entries. The purge is recorded in the audit log.");
  await expect(page.getByText("No entries match")).toBeVisible();
});
