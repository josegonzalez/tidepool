// A fixture for specs that need an account of their own: join(options)
// makes a developer invite as the signed-in admin, accepts it on the
// invite page in a new signed-out browser context, and returns that
// context's page, signed in as the new user. The contexts are closed after
// the test, and each fails the test on a console error other than the
// browser's note about a refused request whose status the test expects
// (allowStatus).
import crypto from "node:crypto";
import { test as base, expect } from "./fixtures.mjs";

export const memberPassword = "a developer's password";

export const test = base.extend({
  join: async ({ browser, request, baseURL }, use) => {
    const joined = [];
    await use(async ({ viewport, theme } = {}) => {
      const answer = await request.post("/api/invites", { data: { role: "developer" } });
      expect(answer.status()).toBe(201);
      const { token } = await answer.json();
      const username = "dev-" + crypto.randomBytes(4).toString("hex");
      const context = await browser.newContext({ baseURL, storageState: { cookies: [], origins: [] }, viewport });
      if (theme) {
        await context.addCookies([{ name: "tidepool_theme", value: theme, url: baseURL }]);
      }
      const page = await context.newPage();
      const member = { page, context, username, errors: [], allowed: [] };
      joined.push(member);
      // Accepting an invite takes the server's one password-hashing slot
      // without waiting for it, so a test joining at the same time as
      // another is told to try again (429): it does.
      await page.goto("/invite?token=" + encodeURIComponent(token));
      await expect(page.getByRole("heading", { name: "Join Tidepool" })).toBeVisible();
      for (let attempt = 0; ; attempt++) {
        await page.getByLabel("Username").fill(username);
        await page.getByLabel("Password", { exact: true }).fill(memberPassword);
        await page.getByLabel("Password again").fill(memberPassword);
        const sent = page.waitForResponse((r) => r.request().method() === "POST" && new URL(r.url()).pathname === "/invite");
        await page.getByRole("button", { name: "Accept invite" }).click();
        if ((await sent).status() !== 429 || attempt === 9) {
          break;
        }
        await page.waitForLoadState();
      }
      await expect(page).toHaveURL(/\/$/);
      // Only errors after joining count.
      page.on("console", (msg) => msg.type() === "error" && member.errors.push(msg.text()));
      page.on("pageerror", (err) => member.errors.push(err.message));
      member.allowStatus = (...statuses) => member.allowed.push(...statuses);
      return member;
    });
    try {
      for (const { errors, allowed } of joined) {
        const refused = new RegExp(`^Failed to load resource: the server responded with a status of (${allowed.join("|") || "none"}) `);
        expect(errors.filter((text) => !refused.test(text)), "console errors").toEqual([]);
      }
    } finally {
      await Promise.all(joined.map(({ context }) => context.close()));
    }
  },
});

export { expect };

// publicKey returns a new Ed25519 public key in authorized_keys form.
export function publicKey(comment) {
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  const field = (b) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b]);
  const blob = Buffer.concat([field(Buffer.from("ssh-ed25519")), field(raw)]);
  return `ssh-ed25519 ${blob.toString("base64")} ${comment}`;
}
