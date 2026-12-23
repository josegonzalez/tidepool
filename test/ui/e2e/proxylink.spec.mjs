// Linking a built-in account to an auth proxy identity (#99): the admin
// makes a link invite for a proxy name on the user's page, its owner opens
// the link through the proxy (a browser context that sends the proxy's
// user header, which the test server trusts from this machine) and enters
// the account's password, and the admin unlinks it.
import crypto from "node:crypto";
import { test, expect, memberPassword } from "../join.mjs";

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

// throughProxy opens a signed-out browser context that sends the proxy's
// user header for name.
async function throughProxy(browser, baseURL, name) {
  return browser.newContext({
    baseURL,
    storageState: { cookies: [], origins: [] },
    extraHTTPHeaders: { "X-Forwarded-User": name },
  });
}

test("a built-in account is linked to a proxy identity and unlinked", async ({ page, request, join, browser, baseURL, watch }) => {
  const member = await join();
  const id = await userID(request, member.username);
  await page.goto("/admin/users/" + id);
  const card = page.locator("section", { has: page.getByRole("heading", { name: "Proxy sign-in" }) });
  await expect(card).toContainText("Not linked.");
  const proxyName = unique("sso");
  await card.getByLabel("Proxy user").fill(proxyName);
  await card.getByLabel("Valid for").fill("1");
  await card.getByRole("button", { name: "Create link invite" }).click();
  await expect(page.getByRole("status")).toHaveText(/^Made a link invite\. Send the link to /);
  const link = page.locator("#new-link-invite");
  await expect(link).toHaveText(/\/invite\?token=tpi_/);
  const target = new URL(await link.textContent());

  // Opened without the proxy, the link says to use it.
  await member.page.goto(target.pathname + target.search);
  await expect(member.page.getByRole("heading", { name: "Link your account" })).toBeVisible();
  await expect(member.page.getByText("Open this link through the auth proxy to accept it.")).toBeVisible();
  await expect(member.page.getByRole("button", { name: "Link account" })).toHaveCount(0);

  // Through the proxy as another name, the page says it isn't theirs.
  const other = await throughProxy(browser, baseURL, unique("other"));
  try {
    const wrong = await other.newPage();
    watch(wrong);
    await wrong.goto(target.pathname + target.search);
    await expect(wrong.locator("[data-link-blocked]")).toContainText("This invite is for another proxy name");
    await expect(wrong.getByRole("button", { name: "Link account" })).toHaveCount(0);
  } finally {
    await other.close();
  }

  // Through the proxy as the name, with the password, it links the
  // account.
  const context = await throughProxy(browser, baseURL, proxyName);
  try {
    const proxied = await context.newPage();
    watch(proxied);
    await proxied.goto(target.pathname + target.search);
    await expect(proxied.getByRole("heading", { name: "Link your account" })).toBeVisible();
    await expect(proxied.locator(".auth-card")).toContainText(`links the Tidepool account ${member.username} to your proxy identity ${proxyName}`);
    await proxied.getByLabel(`Password of ${member.username}`).fill("not the password");
    await proxied.getByRole("button", { name: "Link account" }).click();
    await expect(proxied.getByRole("alert")).toHaveText("That password is not the account's password.");
    await proxied.getByLabel(`Password of ${member.username}`).fill(memberPassword);
    await proxied.getByRole("button", { name: "Link account" }).click();
    await expect(proxied).toHaveURL(/\/$/);
    await expect(proxied.locator(".account-btn")).toContainText(member.username);
    await proxied.goto("/account");
    await expect(proxied.locator("[data-linked-proxy-name]")).toHaveText(proxyName);

    // The admin sees the link, and unlinks it.
    await page.reload();
    await expect(card.getByText("linked", { exact: true })).toBeVisible();
    await expect(card.locator("[data-proxy-name]")).toHaveText(proxyName);
    page.once("dialog", (dialog) => dialog.accept());
    await card.getByRole("button", { name: "Unlink" }).click();
    await expect(page.getByRole("status")).toHaveText(/^The account is unlinked/);
    await expect(card).toContainText("Not linked.");

    // The proxy name no longer reaches the account: it is a new proxy
    // account of its own.
    await proxied.goto("/account");
    await expect(proxied.locator(".account-btn")).toContainText(proxyName);
  } finally {
    await context.close();
  }
});

test("a link invite is made on the invites page", async ({ page, join }) => {
  const member = await join();
  await page.goto("/admin/invites");
  const card = page.locator("section", { has: page.getByRole("heading", { name: "Link an account to the proxy" }) });
  const proxyName = unique("sso");
  await card.getByLabel("Account").fill(member.username);
  await card.getByLabel("Proxy user").fill(proxyName);
  await card.getByRole("button", { name: "Create link invite" }).click();
  await expect(page.getByRole("status")).toHaveText(`Made a link invite for ${member.username}. Send the link to them: opened through the auth proxy as ${proxyName}, with the account's password, it links the account to that proxy identity.`);
  await expect(page.locator("#new-invite-link")).toHaveText(/\/invite\?token=tpi_/);
  const row = page.getByRole("row", { name: new RegExp("Link " + member.username) });
  await expect(row).toBeVisible();
  page.once("dialog", (dialog) => dialog.accept());
  await row.getByRole("button", { name: `Revoke the link invite for ${member.username}` }).first().click();
  await expect(page.getByRole("status")).toHaveText("The invite is revoked; its link no longer works.");

  // An unknown account is refused.
  await card.getByLabel("Account").fill(unique("nobody"));
  await card.getByLabel("Proxy user").fill(unique("sso"));
  await card.getByRole("button", { name: "Create link invite" }).click();
  await expect(page.getByRole("alert")).toHaveText("No user has that username.");
});
