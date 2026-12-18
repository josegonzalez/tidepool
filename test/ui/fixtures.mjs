// The test fixture every spec uses: it fails a test when the page logs a
// console error or throws, which is also how Content-Security-Policy
// violations show up. A spec that expects an error, such as the browser's
// note about a page answered with 401, lists it in expectedErrors.
import { test as base, expect } from "@playwright/test";

export const test = base.extend({
  expectedErrors: [[], { option: true }],
  page: async ({ page, expectedErrors }, use) => {
    const errors = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        errors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => errors.push(err.message));
    await use(page);
    const unexpected = errors.filter((text) => !expectedErrors.some((re) => re.test(text)));
    expect(unexpected, "console errors").toEqual([]);
  },
});

export { expect };

// attempt returns name as is on a test's first run, and with the repeat
// and retry added on later ones, so a retry or a --repeat-each copy never
// finds the name taken by an earlier attempt against the same server.
export function attempt(name) {
  const { repeatEachIndex, retry } = test.info();
  return name + (repeatEachIndex ? `-${repeatEachIndex}` : "") + (retry ? `-retry${retry}` : "");
}

// swapPanel clicks button, whose form htmx sends, and waits until the
// answer has replaced the page's panel ([data-panel]). A message on the
// page can't tell one save from the next when both say the same thing,
// and acting on the old panel while the save is in flight is lost: htmx
// drops a second request from the same form, and the swap undoes what
// was changed meanwhile.
export async function swapPanel(page, button) {
  const panel = await page.locator("[data-panel]").elementHandle();
  await button.click();
  await page.waitForFunction((el) => !el.isConnected, panel);
  await panel.dispose();
}
