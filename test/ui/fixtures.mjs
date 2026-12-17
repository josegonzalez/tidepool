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
