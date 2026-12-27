// The registered hosts' pages (PRD §14.7): an admin registers a host,
// decides on its SSH host key on its page, edits its labels and makes a join
// token, and a developer finds the hosts they may use and connects from
// the list.
import crypto from "node:crypto";
import { test, publicKey } from "../join.mjs";
import { expect } from "../fixtures.mjs";

// Registering a host with a key another has answers 409.
test.use({ expectedErrors: [/^Failed to load resource: the server responded with a status of 409 /] });

const phone = { width: 390, height: 844 };
const desktop = { width: 1280, height: 900 };

// shoot takes the page in both themes at desktop and phone sizes, and
// checks that a phone doesn't scroll sideways.
async function shoot(page, name) {
  for (const theme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: theme });
    for (const [size, viewport] of [["desktop", desktop], ["phone", phone]]) {
      await page.setViewportSize(viewport);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${name} on a ${size}`).toBe(0);
      await page.screenshot({ path: `test-results/screenshots/${name}-${theme}-${size}.png`, fullPage: true, animations: "disabled" });
    }
  }
  await page.setViewportSize(desktop);
}

test("hosts are registered, found, decided on and connected to", async ({ page, join, request }) => {
  const suffix = crypto.randomBytes(4).toString("hex");
  const profile = ("web-" + suffix + "-").padEnd(64, "longest");
  let answer = await request.post("/api/admin/host-profiles", { data: { name: profile, spec: {} } });
  expect(answer.status()).toBe(201);
  const label = "ui-test=" + suffix;

  // Register a host with its key left out.
  await page.goto("/hosts");
  await page.getByRole("link", { name: "Register host" }).click();
  await page.getByLabel("Name", { exact: true }).fill("db-" + suffix);
  await page.getByLabel("Address").fill("192.0.2.10");
  await page.getByLabel("Profile", { exact: true }).selectOption(profile);
  await page.getByLabel("Labels").fill(`${label}\nenv=prod`);
  await shoot(page, "host-register");
  await page.getByRole("button", { name: "Register host" }).click();
  await expect(page.getByRole("status")).toHaveText("The host is registered.");
  const db = new URL(page.url()).pathname;
  await page.context().grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.getByRole("button", { name: "Copy" }).first().click();
  await expect(page.getByRole("button", { name: "Copied" })).toBeVisible();

  // Another with a key pasted, which a third then can't share unasked.
  const register = async (name) => {
    await page.goto("/hosts/register");
    await page.getByLabel("Name", { exact: true }).fill(name + "-" + suffix);
    await page.getByLabel("Address").fill("192.0.2.11");
    await page.getByLabel("Profile", { exact: true }).selectOption(profile);
    await page.getByLabel("Labels").fill(label);
    await page.getByLabel("SSH host key").fill(key);
    await page.getByRole("button", { name: "Register host" }).click();
  };
  const key = publicKey("");
  await register("web");
  await expect(page.getByRole("status")).toHaveText("The host is registered.");
  await register("copy");
  await expect(page.getByRole("alert")).toContainText("Nothing was registered.");
  await page.getByLabel("Register it with this key anyway").check();
  await page.getByRole("button", { name: "Register host" }).click();
  await expect(page.getByRole("status")).toHaveText("The host is registered.");

  // A developer with a login on them, and one they may only ask for.
  const labels = { "ui-test": suffix };
  answer = await request.post("/api/admin/permission-sets", {
    data: {
      name: "hosts " + suffix,
      permissions: { host_logins: [{ labels: { ...labels, env: "prod" }, logins: ["deploy"] }], request_access: [{ labels, logins: ["root"] }] },
    },
  });
  expect(answer.status()).toBe(201);
  const set = await answer.json();
  const member = await join();
  const me = await (await member.context.request.get("/api/me")).json();
  await member.page.goto("about:blank");
  expect((await request.put(`/api/users/${me.id}/permission-sets/${set.id}`)).ok()).toBe(true);
  await member.page.goto("/hosts");
  await expect(member.page.getByRole("heading", { name: "3 hosts" })).toBeVisible();
  await expect(member.page.getByRole("link", { name: "Register host" })).toHaveCount(0);
  await member.page.setViewportSize(phone);
  await member.page.getByRole("link", { name: "db-" + suffix, exact: true }).click();
  for (const connect of await member.page.getByRole("link", { name: "Connect" }).all()) {
    expect((await connect.boundingBox()).height).toBeGreaterThanOrEqual(44);
  }
  await member.page.setViewportSize(desktop);
  await member.page.goBack();
  await member.page.getByRole("link", { name: "Connect to db-" + suffix }).click();
  await expect(member.page.locator("[data-terminal-state]")).toHaveText("Session ended: exit 1");

  // The first connection showed the key, which an admin decides on.
  await page.goto("/hosts?q=" + suffix);
  await expect(page.locator("[data-attention]")).toContainText("for a decision on");
  await expect(page.getByRole("row", { name: "db-" + suffix })).toContainText("waits for you");
  await shoot(page, "hosts");
  await member.page.goto(db);
  await expect(member.page.locator("[data-host-warning]")).toHaveText("Nobody can connect: its SSH host key waits for an admin.");
  await page.getByRole("link", { name: "db-" + suffix }).click();
  await shoot(page, "host-key");
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Accept" }).click();
  await expect(page.getByRole("status")).toContainText("The host key is pinned.");
  await shoot(page, "host");

  // The search and the filters change the list in place, without losing
  // the field's focus, and labels narrow it.
  await page.goto("/hosts");
  const search = page.getByRole("searchbox", { name: "Search" });
  await search.pressSequentially("web-" + suffix);
  await expect(page.getByRole("heading", { name: "1 host" })).toBeVisible();
  await expect(search).toBeFocused();
  await expect(page).toHaveURL(new RegExp("q=web-" + suffix));
  // What is typed while an answer is on its way stays.
  const gate = Promise.withResolvers();
  await page.route(/\/hosts\?.*q=copy/, async (route) => {
    await gate.promise;
    await route.continue();
  }, { times: 1 });
  const asked = page.waitForRequest(/\/hosts\?.*q=copy/);
  await search.fill("copy");
  await asked;
  const shown = page.waitForResponse(/\/hosts\?.*q=copy/);
  await search.evaluate((el) => (el.value = "copy-more"));
  gate.resolve();
  await shown;
  await expect(page.locator("#hosts-results")).toContainText("copy-" + suffix);
  await expect(search).toHaveValue("copy-more");
  // Leaving the field for a host's name doesn't load the table again under
  // a slow click.
  await search.fill("web-" + suffix);
  await expect(page).toHaveURL(new RegExp("q=web-" + suffix));
  await page.getByRole("link", { name: "web-" + suffix, exact: true }).click({ delay: 600 });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("web-" + suffix);
  // The health filter works again after it changed the table.
  await page.goto("/hosts?q=" + suffix);
  const health = page.getByLabel("Health", { exact: true });
  await health.selectOption("ok");
  await expect(page.locator("#hosts-results")).toContainText("No host matches");
  await health.selectOption("unknown");
  await expect(page.getByRole("link", { name: "web-" + suffix, exact: true })).toBeVisible();
  await page.goto("/hosts?q=" + suffix);
  await page.getByRole("link", { name: "env=prod" }).click();
  await expect(page.getByRole("row", { name: "db-" + suffix })).toBeVisible();
  await page.getByRole("link", { name: "Remove env=prod" }).click();
  await expect(page).toHaveURL("/hosts?q=" + suffix);

  // A name of 64 characters fits a phone, and the labels behind "+2" open
  // with the keyboard.
  const long = (suffix + "-" + "x".repeat(64)).slice(0, 64);
  answer = await request.post("/api/hosts", {
    data: { name: long, address: "192.0.2.12", profile, labels: { a: "1", b: "2", c: "3", d: "4", e: "5" } },
  });
  expect(answer.status()).toBe(201);
  await page.goto("/hosts?q=" + long);
  await page.locator(".host-more summary").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name: "e=5" })).toBeVisible();
  await shoot(page, "hosts-long");
  await page.getByRole("link", { name: long, exact: true }).click();
  await shoot(page, "host-long");
  await page.getByRole("link", { name: "Edit" }).click();
  await shoot(page, "host-edit-long");

  // Labels, edited.
  await page.goto(db);
  await page.getByRole("link", { name: "Edit" }).click();
  await shoot(page, "host-edit");
  await page.getByRole("textbox", { name: "Labels" }).fill(`${label}\nenv=staging`);
  await page.getByRole("button", { name: "Save labels" }).click();
  await expect(page.getByRole("status")).toHaveText("The labels are saved.");
  await expect(page.getByRole("link", { name: "env=staging" })).toBeVisible();
  // They gave the developer the login, so it is gone and can be asked for.
  await member.page.goto(db);
  await expect(member.page.locator("[data-host-asks]")).toContainText("root");
  await expect(member.page.getByRole("link", { name: "Connect" })).toHaveCount(0);

  // Deregistered, the page says what is left to do.
  await page.goto(db);
  await page.getByRole("link", { name: "Deregister" }).click();
  await shoot(page, "host-deregister");
  // The longer name the button gets for a second confirmation fits a phone.
  await page.setViewportSize({ width: 320, height: 844 });
  await page.getByRole("button", { name: "Deregister" }).evaluate((el) => (el.textContent = "Deregister it all the same"));
  for (const el of [page.getByRole("link", { name: "Cancel" }), page.getByRole("button", { name: "Deregister" })]) {
    const box = await el.boundingBox();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(320);
  }
  await page.setViewportSize(desktop);
  await page.getByRole("button", { name: "Deregister" }).click();
  await expect(page.getByRole("status")).toContainText("The host is deregistered");
  await expect(page.getByText("until you take these lines out")).toBeVisible();

  // A join token is shown once.
  await page.goto("/hosts/enroll");
  await page.getByLabel("Profile", { exact: true }).selectOption(profile);
  await page.getByRole("button", { name: "Create a join token" }).click();
  await expect(page.locator("#join-token")).not.toBeEmpty();
  await expect(page.locator("#join-ca")).toContainText("BEGIN CERTIFICATE");
  await expect(page.locator("#join-command")).toContainText("tidepool agent enroll --agent-url https://");
  await page.evaluate(() => document.getElementById("join-token").replaceChildren("tidepool_join_example"));
  await shoot(page, "host-enroll");
});

test("a host profile is made, changed and published", async ({ page }) => {
  const name = ("strict-" + crypto.randomBytes(4).toString("hex") + "-").padEnd(64, "longest");
  await page.goto("/admin/host-profiles/new");
  await page.waitForFunction(() => window.Alpine !== undefined);
  await page.getByLabel("Name", { exact: true }).fill(name);
  await page.getByLabel("break-glass", { exact: true }).check();
  await page.getByRole("button", { name: "Create host profile" }).click();
  await expect(page.getByRole("status")).toHaveText("Created the host profile.");
  await expect(page.locator('.tf[data-key="breakglass"]')).toHaveClass(/tf-set/);
  await expect(page.locator('.tf[data-key="sudo"]')).not.toHaveClass(/tf-set/);

  // With nothing to publish the dialog says so, and a missing name is
  // pointed at instead of opening it.
  await page.waitForFunction(() => window.Alpine !== undefined);
  const dialog = page.getByRole("dialog", { name: `Publish ${name} v2` });
  await page.getByRole("button", { name: "Publish v2" }).click();
  await expect(dialog).toContainText("Nothing changed yet.");
  await expect(dialog.getByRole("button", { name: "Publish", exact: true })).toBeDisabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByLabel("Name", { exact: true }).fill("");
  await page.getByRole("button", { name: "Publish v2" }).click();
  await expect(page.getByLabel("Name", { exact: true })).toBeFocused();
  await expect(dialog).toBeHidden();
  await page.getByLabel("Name", { exact: true }).fill(name);

  // The dialog lists what changes before it is published, a field fixed at
  // its default too.
  await page.locator('select[name="f.recording"]').selectOption("off");
  await page.locator('select[name="f.recording"]').selectOption("output_input");
  await page.locator('select[name="f.approvals_required"]').selectOption("2");
  await page.getByRole("button", { name: "Inherit the host default for breakglass" }).click();
  await expect(page.locator(".tpl-changes")).toHaveText("3 unpublished changes");
  await shoot(page, "host-profile");
  await page.getByRole("button", { name: "Publish v2" }).click();
  await expect(dialog.getByRole("row", { name: "Requests: approvals needed" })).toHaveText("Requests: approvals needed1 (default)2");
  await expect(dialog.getByRole("row", { name: "Requests: break-glass" })).toHaveText("Requests: break-glasstruefalse (default)");
  await expect(dialog.getByRole("row", { name: "Recording: record" })).toHaveText("Recording: recordoutput_input (default)output_input");
  await shoot(page, "host-profile-publish");
  await dialog.getByRole("button", { name: "Publish", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Published version 2.");
  await expect(page.locator(".tpl-versions")).toContainText("approvals_required, breakglass, recording");

  // After Back, edits that weren't published are gone, not shown uncounted.
  await page.waitForFunction(() => window.Alpine !== undefined);
  await page.getByLabel("standing access", { exact: true }).uncheck();
  await page.getByLabel("at most", { exact: true }).fill("3h");
  page.once("dialog", (d) => d.accept());
  await page.goto("/admin/host-profiles");
  await expect(page.getByRole("link", { name, exact: true })).toBeVisible();
  await shoot(page, "host-profiles");
  await page.goBack();
  await page.waitForFunction(() => window.Alpine !== undefined);
  await expect(page.getByLabel("standing access", { exact: true })).toBeChecked();
  await expect(page.locator(".tpl-changes")).toBeHidden();
});
