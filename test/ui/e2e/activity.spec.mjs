// The activity feed on the home page: entries published while the page is
// open arrive over SSE without a reload, the kind filter replaces the
// feed, and "Load more" adds the next page. Entries are published through
// the uitest build's test route (commands/uitest.go).
import { test, expect } from "../fixtures.mjs";

// Counts the streams htmx's sse extension opened, from before the page's
// own scripts run, so a test can wait for a stream without a race.
test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    window.sseOpened = 0;
    document.addEventListener("htmx:sseOpen", () => {
      window.sseOpened++;
    });
  });
});

async function streamsOpened(page, n) {
  await page.waitForFunction((want) => window.sseOpened >= want, n);
}

async function publish(request, owner, target, summary, kind = "lifecycle") {
  const res = await request.post("/test/activity", { form: { target, summary, kind, owner } });
  expect(res.status()).toBe(204);
}

// readAsNewOwner reads the feed as an owner only this test's entries
// have, through the uitest build's test viewer, so the signed-in admin's
// "Mine" holds nothing else.
async function readAsNewOwner(context, baseURL) {
  const owner = "u-" + Math.random().toString(36).slice(2);
  await context.addCookies([{ name: "tidepool_test_viewer", value: owner, url: baseURL }]);
  return owner;
}

test("a published entry appears in the feed without a reload", async ({ page, request, context, baseURL }) => {
  const owner = await readAsNewOwner(context, baseURL);
  await page.goto("/");
  await streamsOpened(page, 1);

  const summary = "live " + Math.random().toString(36).slice(2);
  await publish(request, owner, "live-otter", summary);
  const entry = page.locator("#activity-list .feed-entry", { hasText: summary });
  await expect(entry).toHaveCount(1);
  await expect(entry.locator(".feed-target")).toHaveText("live-otter");
  await expect(page.locator('[data-empty="activity"]')).toBeHidden();
});

test("the kind filter replaces the feed and keeps it live", async ({ page, request, context, baseURL }) => {
  const owner = await readAsNewOwner(context, baseURL);
  const tag = Math.random().toString(36).slice(2);
  await publish(request, owner, "job " + tag, "job " + tag + " passed", "job");
  await publish(request, owner, "srv-" + tag, "lifecycle " + tag);
  await page.goto("/");
  await expect(page.locator(".feed-entry", { hasText: "lifecycle " + tag })).toHaveCount(1);
  await streamsOpened(page, 1);

  await page.getByLabel("Kind").selectOption("job");
  await expect(page).toHaveURL(/kind=job/);
  await expect(page.locator(".feed-entry", { hasText: "lifecycle " + tag })).toHaveCount(0);
  await expect(page.locator(".feed-entry", { hasText: "job " + tag + " passed" })).toHaveCount(1);
  await streamsOpened(page, 2);

  // The new stream carries jobs only.
  await publish(request, owner, "srv-" + tag, "later lifecycle " + tag);
  await publish(request, owner, "job " + tag, "later job " + tag, "job");
  await expect(page.locator(".feed-entry", { hasText: "later job " + tag })).toHaveCount(1);
  await expect(page.locator(".feed-entry", { hasText: "later lifecycle " + tag })).toHaveCount(0);
});

test("whose activity is Mine by default once signed in", async ({ page }) => {
  await page.goto("/");
  const who = page.getByLabel("Whose activity");
  await expect(who).toHaveValue("mine");
  await expect(who.locator('option[value="mine"]')).toBeEnabled();
});

test("Load more adds the next page", async ({ page, request, context, baseURL }) => {
  const owner = await readAsNewOwner(context, baseURL);
  const tag = Math.random().toString(36).slice(2);
  for (let i = 0; i < 60; i++) {
    await publish(request, owner, "bulk-" + tag, "bulk " + tag + " " + i);
  }
  await page.goto("/");
  const entries = page.locator("#activity-list .feed-entry");
  const first = await entries.count();
  expect(first).toBeGreaterThanOrEqual(50);
  await page.getByRole("button", { name: "Load more" }).click();
  await expect.poll(() => entries.count()).toBeGreaterThan(first);
  const ids = await entries.evaluateAll((els) => els.map((el) => el.id));
  expect(new Set(ids).size).toBe(ids.length);
});

test("a live entry that arrives late takes its place by id", async ({ page, context, request, baseURL }) => {
  // Read the feed as an owner only this test's entries have, through the
  // uitest build's test viewer, so the list holds nothing else.
  const owner = "u-" + Math.random().toString(36).slice(2);
  await context.addCookies([{ name: "tidepool_test_viewer", value: owner, url: baseURL }]);
  await page.goto("/");
  await streamsOpened(page, 1);
  for (const summary of ["first", "second", "third"]) {
    const res = await request.post("/test/activity", { form: { target: "order-vm", summary, owner } });
    expect(res.status()).toBe(204);
  }
  const summaries = page.locator("#activity-list .feed-entry .feed-summary");
  await expect(summaries).toHaveText(["third", "second", "first"]);

  // Deliver "second" again as if it had arrived after "third": it goes
  // back between them, and a copy of an entry already shown is dropped.
  await page.evaluate(() => {
    const list = document.getElementById("activity-list");
    const deliver = (html) =>
      list.dispatchEvent(new CustomEvent("htmx:sseBeforeMessage", { bubbles: true, cancelable: true, detail: { data: html } }));
    const second = list.querySelectorAll(".feed-entry")[1];
    const html = second.outerHTML;
    second.remove();
    deliver(html);
    deliver(html);
  });
  await expect(summaries).toHaveText(["third", "second", "first"]);
});
