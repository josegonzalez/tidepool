// The access pages (PRD §14.8): a developer asks for access to a host and
// to those with a label, an admin approves one and denies the other, and the
// developer breaks the glass, which the admin ends and reviews.
import crypto from "node:crypto";
import { test, expect } from "../join.mjs";

const phone = { width: 390, height: 844 };
const desktop = { width: 1280, height: 900 };

// fits checks that the page doesn't scroll sideways and cuts no button off.
async function fits(page, name) {
  const wide = await page.evaluate(() => [
    document.documentElement.scrollWidth - document.documentElement.clientWidth,
    ...Array.from(document.querySelectorAll(".btn, select, input"))
      .filter((el) => el.checkVisibility())
      .filter((el) => el.getBoundingClientRect().left < 0 || el.getBoundingClientRect().right > window.innerWidth)
      .map((el) => el.textContent.trim() || el.id),
  ]);
  expect(wide, name).toEqual([0]);
}

// shoot takes the page in both themes at desktop and phone sizes, and
// checks that it fits, on the narrowest phones too.
async function shoot(page, name) {
  await page.setViewportSize({ width: 320, height: 700 });
  await fits(page, `${name} at 320 px`);
  for (const theme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: theme });
    for (const [size, viewport] of [["desktop", desktop], ["phone", phone]]) {
      await page.setViewportSize(viewport);
      await fits(page, `${name} on a ${size}`);
      await page.screenshot({ path: `test-results/screenshots/${name}-${theme}-${size}.png`, fullPage: true, animations: "disabled" });
    }
  }
  await page.setViewportSize(desktop);
}

test("access is asked for, decided on, broken into and reviewed", async ({ page, join, request }) => {
  const suffix = crypto.randomBytes(4).toString("hex");
  const labels = { "ui-test": suffix };
  const post = async (path, data) => {
    const answer = await request.post(path, { data });
    expect(answer.status(), path).toBe(201);
    return answer.json();
  };
  await post("/api/admin/host-profiles", { name: "strict-" + suffix, spec: { standing_access: false, breakglass: true } });
  const db = "db-" + suffix;
  const web = `web-${suffix}-with-a-name-as-long-as-some-inventories-make-them`;
  await post("/api/hosts", { name: db, address: "192.0.2.10", profile: "strict-" + suffix, labels: { ...labels, env: "prod" } });
  await post("/api/hosts", { name: web, address: "192.0.2.11", profile: "strict-" + suffix, labels });
  const set = await post("/api/admin/permission-sets", {
    name: "access " + suffix,
    permissions: { request_access: [{ labels, logins: ["root"] }, { labels: { ...labels, env: "prod" }, logins: ["deploy"] }], break_glass: true },
  });
  const member = await join();
  const dev = member.page;
  const me = await (await member.context.request.get("/api/me")).json();
  await dev.goto("about:blank");
  expect((await request.put(`/api/users/${me.id}/permission-sets/${set.id}`)).ok()).toBe(true);

  // From the list to the form, whose logins follow the host picked.
  await dev.goto("/hosts");
  await dev.getByRole("link", { name: `Request access to ${web}` }).click();
  await expect(dev.getByRole("radio", { name: "root" })).toBeChecked();
  await expect(dev.getByRole("radio", { name: "deploy" })).toHaveCount(0);
  await dev.getByLabel("Reason").fill("INC-1, <b>slow</b> queries");
  await dev.getByLabel("Host", { exact: true }).selectOption(db);
  await dev.getByRole("radio", { name: "deploy" }).check();
  await expect(dev.getByLabel("Reason")).toHaveValue("INC-1, <b>slow</b> queries");
  await dev.getByLabel("For", { exact: true }).fill("2h");
  await shoot(dev, "access-ask");
  await dev.getByRole("button", { name: "Send request" }).click();
  await expect(dev.getByRole("status")).toContainText("The request is sent.");

  // For labels the hosts show before it is sent.
  await dev.goto("/access/request");
  await dev.getByRole("radio", { name: "All hosts with the labels" }).check();
  await dev.getByRole("textbox", { name: "Labels" }).fill("ui-test=" + suffix);
  await dev.getByRole("radio", { name: "deploy" }).check();
  await dev.getByLabel("For", { exact: true }).fill("1h");
  await dev.getByLabel("Reason").fill("INC-2");
  await dev.getByRole("button", { name: "Send request" }).click();
  await expect(dev.locator("[data-covered]")).toContainText(`Left out: ${web}`);
  // What was shown goes once the form is for something else.
  await dev.getByRole("radio", { name: "One host" }).check();
  await expect(dev.locator("[data-covered]")).toHaveCount(0);
  await expect(dev.getByRole("button", { name: "Send request", exact: true })).toBeVisible();
  await dev.getByRole("radio", { name: "All hosts with the labels" }).check();
  await dev.getByRole("radio", { name: "deploy" }).check();
  await dev.getByRole("button", { name: "Send request", exact: true }).click();
  await expect(dev.locator("[data-covered]")).toBeVisible();
  await dev.getByRole("radio", { name: "root" }).check();
  await dev.getByRole("textbox", { name: "Labels" }).press("End");
  await dev.getByRole("textbox", { name: "Labels" }).pressSequentially(" env=prod");
  await expect(dev.locator("[data-covered]")).toHaveCount(0);
  // A click as slow as a person's, straight from the field, counts.
  await dev.getByRole("button", { name: "Send request", exact: true }).click({ delay: 100 });
  await expect(dev.locator("[data-covered] li")).toHaveCount(1);
  await dev.getByRole("textbox", { name: "Labels" }).fill("ui-test=" + suffix);
  await dev.getByRole("button", { name: "Send request", exact: true }).click({ delay: 100 });
  await expect(dev.locator("[data-covered] li")).toHaveCount(2);
  await shoot(dev, "access-ask-labels");
  await dev.getByRole("button", { name: `Send request for ${db} and ${web}` }).click();
  await expect(dev.getByRole("heading", { name: "Your request for access to 2 hosts" })).toBeVisible();
  await dev.goto("/access");
  await shoot(dev, "access-mine");

  // What is typed while another host's logins load stays.
  await page.goto(`/access/request?labels=ui-test%3D${suffix}`);
  await page.getByLabel("Host", { exact: true }).selectOption(db);
  let answer;
  const held = new Promise((resolve) => (answer = resolve));
  await page.route("**/access/request", async (route) => {
    await held;
    await route.continue();
  });
  const swapped = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/access/request"));
  await page.getByLabel("Host", { exact: true }).selectOption(web);
  await page.getByRole("radio", { name: "another account" }).check();
  await page.getByLabel("Name of the other account").fill("postgres");
  answer();
  await swapped;
  await expect(page.locator("#access-logins.htmx-added, #access-logins.htmx-settling")).toHaveCount(0);
  await expect(page.getByRole("radio", { name: "another account" })).toBeChecked();
  await expect(page.getByLabel("Name of the other account")).toHaveValue("postgres");
  await page.unroute("**/access/request");

  // The admin sees both, approves the one and denies the other.
  await page.goto("/access?tab=decide");
  const card = (reason) => page.locator("section[data-request]", { hasText: member.username }).filter({ hasText: reason });
  await expect(card("INC-1").locator("[data-reason]")).toHaveText("INC-1, <b>slow</b> queries");
  await shoot(page, "access-decide");
  await card("INC-1").getByRole("button", { name: `Approve for ${db}`, exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("The request is approved.");
  await page.goto("/access?tab=decide");
  await card("INC-2").getByRole("button", { name: "Deny" }).click();
  const dialog = page.getByRole("dialog", { name: "Deny this request?" });
  await expect(dialog.getByLabel("Reason, which the requester sees")).toBeFocused();
  await page.screenshot({ path: "test-results/screenshots/access-deny.png", animations: "disabled" });
  await dialog.getByRole("button", { name: "Keep it" }).click();
  await expect(dialog).toBeHidden();
  await card("INC-2").getByRole("button", { name: "Deny" }).click();
  await dialog.getByRole("textbox").fill("use the runbook");
  await dialog.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByRole("status")).toHaveText("The request is denied.");
  await dev.goto("/access");
  await expect(dev.getByRole("row", { name: `deploy on ${db}` })).toContainText("active");
  await expect(dev.getByRole("row", { name: `root on ${db}` })).toContainText("use the runbook");

  // Breaking the glass asks again, and goes back without losing anything.
  await dev.getByRole("link", { name: "Break glass" }).click();
  await dev.getByLabel("Host", { exact: true }).selectOption(db);
  await dev.getByRole("radio", { name: "root" }).check();
  await dev.getByLabel("For", { exact: true }).fill("30m");
  await dev.getByLabel("Reason").fill("INC-3: the disk is full");
  await shoot(dev, "access-glass");
  await dev.getByRole("button", { name: "Break glass..." }).click();
  await expect(dev.getByRole("heading", { name: "Break the glass?" })).toBeVisible();
  await shoot(dev, "access-glass-ask");
  await dev.getByRole("button", { name: "Change it" }).click();
  await expect(dev.getByLabel("Reason")).toHaveValue("INC-3: the disk is full");
  await dev.getByRole("button", { name: "Break glass..." }).click();
  await dev.getByRole("button", { name: `Break glass on ${db}` }).click();
  await expect(dev.getByRole("status")).toContainText("You broke the glass.");
  await expect(dev.getByRole("row", { name: `root on ${db}` }).first()).toContainText("break-glass");

  // The admin finds it, ends it and reviews it.
  await page.goto("/access?tab=running");
  await expect(page.getByRole("row", { name: `${member.username} root on ${db}` })).toContainText("break-glass");
  await shoot(page, "access-running");
  await page.goto("/admin/needs-attention");
  await page.getByRole("link", { name: `Open the review of ${member.username}` }).click();
  const review = page.url();
  page.once("dialog", (d) => d.accept());
  await page.getByRole("button", { name: "End it now" }).click();
  await expect(page.getByRole("status")).toContainText("The access is ended");
  await page.goto("/access?tab=reviews");
  await shoot(page, "access-reviews");
  await page.goto(review);
  await shoot(page, "access-review");
  await page.getByLabel("Notes for the other admins").fill("the runbook covers it");
  await page.getByRole("button", { name: "Not justified" }).click();
  await expect(page.getByRole("status")).toHaveText("The review is completed.");
  await expect(page.locator("[data-notes]")).toHaveText("the runbook covers it");
  await dev.goto("/access");
  await expect(dev.getByRole("row", { name: `root on ${db}` }).first()).toContainText("found not justified");
});
