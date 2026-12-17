// The test fixture every spec uses: it fails a test when the page logs a
// console error or throws, which is also how Content-Security-Policy
// violations show up.
import { test as base, expect } from "@playwright/test";

export const test = base.extend({
  page: async ({ page }, use) => {
    const errors = [];
    page.on("console", (msg) => {
      if (msg.type() === "error") {
        errors.push(msg.text());
      }
    });
    page.on("pageerror", (err) => errors.push(err.message));
    await use(page);
    expect(errors, "console errors").toEqual([]);
  },
});

export { expect };
