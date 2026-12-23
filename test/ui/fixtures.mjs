// The test fixture every spec uses: it fails a test when a page logs a
// console error or throws, which is also how Content-Security-Policy
// violations show up. It watches every page of the test's browser
// context, and watch(page) adds a page from a context the test made
// itself. A spec that expects an error, such as the browser's note about
// a page answered with 401, lists it in expectedErrors.
import { test as base, expect } from "@playwright/test";

// listen collects page's console errors and uncaught exceptions in errors.
function listen(page, errors) {
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      errors.push(msg.text());
    }
  });
  page.on("pageerror", (err) => errors.push(err.message));
}

export const test = base.extend({
  expectedErrors: [[], { option: true }],
  consoleErrors: async ({ expectedErrors }, use) => {
    const errors = [];
    await use(errors);
    const unexpected = errors.filter((text) => !expectedErrors.some((re) => re.test(text)));
    expect(unexpected, "console errors").toEqual([]);
  },
  context: async ({ context, consoleErrors }, use) => {
    context.on("page", (page) => listen(page, consoleErrors));
    await use(context);
  },
  watch: async ({ consoleErrors }, use) => {
    await use((page) => listen(page, consoleErrors));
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
