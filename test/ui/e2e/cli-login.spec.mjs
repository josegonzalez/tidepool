// Approving tidepool login in the browser (#270). The CLI's own side is
// tested in commands/; here the specs stand in for it.
import fs from "node:fs";
import http from "node:http";
import { pathToFileURL } from "node:url";
import { startCLI } from "../clilogin.mjs";
import { test, expect } from "../join.mjs";

// listener waits on 127.0.0.1 for the browser, as the CLI does.
async function listener() {
  const urls = [];
  const server = http.createServer((req, res) => {
    urls.push(new URL(req.url, "http://127.0.0.1"));
    res.end("back at the CLI");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { port: server.address().port, urls, close: () => new Promise((resolve) => server.close(resolve)) };
}

test("a link from the CLI is approved and returns to it", async ({ join, request, baseURL }, testInfo) => {
  const { page, username, allowStatus } = await join();
  allowStatus(404);
  const cli = await listener();
  try {
    const { id, state, checkCode, collect } = await startCLI(request, { port: cli.port });
    // The CLI opens a file that goes on to the page, which must find the
    // user signed in.
    const file = testInfo.outputPath("login.html");
    fs.writeFileSync(file, `<!DOCTYPE html><meta http-equiv="refresh" content="0; url=${baseURL}/cli/${id}">`);
    await page.goto(pathToFileURL(file).href);
    await expect(page.getByRole("heading", { name: "Sign in the Tidepool CLI" })).toBeVisible();
    await expect(page.getByText(checkCode, { exact: true })).toBeVisible();
    await expect(page.getByText(username, { exact: true }).first()).toBeVisible();
    await expect(page.getByText("dana-laptop", { exact: true })).toBeVisible();
    await expect(page.locator("[data-other-address]")).toBeVisible();
    await expect(page.getByLabel(/^vm_control/)).toBeChecked();
    await expect(page.getByLabel(/^admin/)).toHaveCount(0);
    await expect(page.getByLabel("Expires in")).toHaveValue("30");
    expect((await collect("guess")).status()).toBe(202);

    await page.getByLabel(/^read/).check();
    await page.getByRole("button", { name: "Approve" }).click();
    await expect(page.getByText("back at the CLI")).toBeVisible();
    // The browser may also ask the listener for a favicon.
    const back = cli.urls.find((u) => u.pathname === "/callback");
    expect(back.searchParams.get("state")).toBe(state);
    const got = await collect(back.searchParams.get("code"));
    expect(got.status()).toBe(200);
    const { token, username: owner } = await got.json();
    expect(token.scope).toBe("read");
    expect(owner).toBe(username);

    await page.goto("/account/tokens");
    await expect(page.getByRole("row", { name: /tidepool login on dana-laptop/ })).toBeVisible();
    // The link is spent.
    await page.goto("/cli/" + id);
    await expect(page.getByText("for a new link")).toBeVisible();
  } finally {
    await cli.close();
  }
});

test("denying a link tells the CLI", async ({ join, request }) => {
  const { page } = await join();
  const cli = await listener();
  try {
    const { id } = await startCLI(request, { port: cli.port });
    await page.goto("/cli/" + id);
    await page.getByRole("button", { name: "Deny" }).click();
    await expect(page.getByText("back at the CLI")).toBeVisible();
    const back = cli.urls.find((u) => u.pathname === "/callback");
    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("code")).toBeNull();
  } finally {
    await cli.close();
  }
});

test("a code is typed, checked and approved", async ({ join, request }) => {
  const { page, allowStatus } = await join();
  allowStatus(404);
  const { userCode, collect } = await startCLI(request);
  await page.goto("/cli");
  await page.getByLabel("Code").fill("BBBB-BBBB");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByLabel("Code").fill(userCode.toLowerCase());
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("If someone sent you the code, deny it")).toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
  await expect(page.getByRole("status")).toContainText("Approved.");
  expect((await collect()).status()).toBe(200);
});
