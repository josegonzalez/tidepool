// Dotfiles (#69): a user's dotfiles settings on the account page, the
// repository a server is created with, and running dotfiles again from
// a server's page, which the progress log shows. Screenshots go to
// test-results/screenshots/.
import { test, expect } from "../join.mjs";
import { serverMember, waitForState, agentConnected } from "../servers.mjs";

test("dotfiles settings are saved, and a bad repository is refused", async ({ join }) => {
  const { page, allowStatus } = await join();
  allowStatus(400);
  await page.goto("/account");
  await page.getByRole("navigation", { name: "Account" }).getByRole("link", { name: "Dotfiles" }).click();
  await expect(page).toHaveURL(/\/account\/dotfiles$/);
  await expect(page).toHaveTitle("Dotfiles · Tidepool");
  await expect(page.getByRole("heading", { name: "Private repositories" })).toBeVisible();

  // A URL that holds a credential is refused, a token in the user part
  // as much as a password, and the form keeps what was typed.
  for (const repo of ["https://me:hunter2@example.com/me/dotfiles.git", "https://ghp_token@example.com/me/dotfiles.git"]) {
    await page.getByLabel("Repository", { exact: true }).fill(repo);
    await page.getByLabel("Setup script", { exact: true }).fill("echo kept\n");
    await page.getByRole("button", { name: "Save dotfiles" }).click();
    await expect(page.getByRole("alert")).toContainText("must not hold a user name, token or password");
    await expect(page.getByLabel("Repository", { exact: true })).toHaveValue(repo);
    await expect(page.getByLabel("Setup script", { exact: true })).toHaveValue("echo kept\n");
  }

  await page.getByLabel("Repository", { exact: true }).fill("https://example.com/me/dotfiles.git");
  await expect(page.getByLabel("Repository", { exact: true })).toHaveValue("https://example.com/me/dotfiles.git");
  await page.getByLabel("Install command", { exact: true }).fill("./install.sh --quiet");
  await page.getByLabel("Setup script", { exact: true }).fill("git config --global pull.rebase true\n");
  await page.getByRole("button", { name: "Save dotfiles" }).click();
  await expect(page.getByRole("status")).toContainText("Your dotfiles settings are saved.");
  await expect(page.getByLabel("Install command", { exact: true })).toHaveValue("./install.sh --quiet");
  await expect(page.getByLabel("Setup script", { exact: true })).toHaveValue("git config --global pull.rebase true\n");
  await page.screenshot({ path: "test-results/screenshots/account-dotfiles-light-desktop.png", fullPage: true });

  // They are the API's too.
  const set = await (await page.context().request.get("/api/me/dotfiles")).json();
  expect(set.repo).toBe("https://example.com/me/dotfiles.git");
  expect(set.command).toBe("./install.sh --quiet");
});

// A repository URL as long as a real one gets: a self-hosted forge with
// nested groups.
const longRepo =
  "https://gitlab.internal.example-corporation.com/platform-engineering/developer-experience/" +
  "internal-tools/cloud-development-environments/tidepool-workspace-bootstrap-and-configuration.git";

test("a server is created with a repository, and its owner can run dotfiles again", async ({ join, request }) => {
  const { member } = await serverMember(join, request);
  const { page } = member;
  member.allowStatus(400, 409);
  await page.goto("/vms/new");
  await page.getByLabel("Repository", { exact: true }).fill(longRepo);
  await page.getByLabel("Branch", { exact: true }).fill("-bad");
  await page.getByRole("button", { name: "Create server" }).click();
  await expect(page.getByRole("alert")).toContainText("branch");
  await expect(page.getByLabel("Repository", { exact: true })).toHaveValue(longRepo);
  await page.getByLabel("Branch", { exact: true }).fill("main");
  await expect(page.getByLabel("Branch", { exact: true })).toHaveValue("main");
  await page.screenshot({ path: "test-results/screenshots/server-new-repo-light-desktop.png", fullPage: true });
  await page.getByRole("button", { name: "Create server" }).click();
  await expect(page).toHaveURL(/\/vms\/[a-z0-9]+$/);
  await expect(page.locator("[data-repo]")).toHaveText(`${longRepo} (main)`);
  // The long URL wraps in the details card rather than widen the page.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

  // Once it runs, its page offers running the dotfiles again. The run
  // is the server's own: the page goes on, and the progress log shows
  // it. The suite's servers have no agent, so the run can't be started,
  // which the page says, and the log too.
  const id = new URL(page.url()).pathname.split("/").pop();
  await waitForState(member, id, "bootstrapping");
  await agentConnected(request, id);
  await waitForState(member, id, "running");
  await page.reload();
  const card = page.locator("[data-dotfiles]");
  await expect(card.getByRole("link", { name: "Your dotfiles" })).toHaveAttribute("href", "/account/dotfiles");
  await expect(card).toContainText("the progress log below shows each step");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await card.getByRole("button", { name: "Run dotfiles again" }).click();
  await expect(page).toHaveTitle(/^Dotfiles on /);
  await expect(page.locator("[data-dotfiles-error]")).toContainText("The dotfiles can't be run");
  await page.getByRole("link", { name: "Back to the server" }).click();
  const log = page.locator(".progress-log");
  await expect(log).toContainText("dotfiles started: the owner asked to run their dotfiles again");
  await expect(log).toContainText("dotfiles failed: the server's agent couldn't be asked");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: "test-results/screenshots/server-dotfiles-light-desktop.png", fullPage: true });
});
