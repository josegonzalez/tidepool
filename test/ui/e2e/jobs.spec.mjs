// The jobs pages (#70): starting a job from the form, following it on
// its page, canceling it, and the list. The uitest build's provider
// makes no instances, so the job stays starting until it is canceled;
// the Go tests cover a job's output, artifacts and end. The pages are
// also written to test-results/screenshots/ for reviewing a change.
import { test } from "../join.mjs";
import { expect } from "../fixtures.mjs";
import { serverMember } from "../servers.mjs";

test("running a job from the form and canceling it", async ({ join, request }) => {
  const { member, template } = await serverMember(join, request);
  const { page } = member;

  await page.goto("/");
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Jobs", exact: true }).click();
  await expect(page).toHaveURL(/\/jobs$/);
  await expect(page.locator("[data-empty=jobs]")).toContainText("No jobs");
  await page.getByRole("link", { name: "Run a job" }).click();

  // The template has two regions, so the form asks which, starting on
  // the first.
  await expect(page.getByLabel("Template", { exact: true }).locator("option:checked")).toHaveText(template);
  await expect(page.getByLabel("Region", { exact: true })).toHaveValue("nyc3");
  await page.getByLabel("Region", { exact: true }).selectOption("sfo3");
  await page.getByLabel("Command", { exact: true }).fill("make test");
  await page.getByLabel("Artifacts", { exact: true }).fill("dist");
  await page.screenshot({ path: "test-results/screenshots/job-new.png", fullPage: true });
  await page.getByRole("button", { name: "Run job" }).click();

  await expect(page).toHaveURL(/\/jobs\/[a-z2-7]{26}$/);
  const state = page.locator(".server-title [data-job-state]");
  await expect(state).toHaveText("starting");
  await expect(page.locator(".details")).toContainText("make test");
  await expect(page.locator("[data-artifacts]")).toContainText("Not collected yet");
  await page.screenshot({ path: "test-results/screenshots/job.png", fullPage: true });

  // Canceling asks first, then the page shows the job canceled, without
  // the button.
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Cancel job" }).click();
  await expect(state).toHaveText("canceled", { timeout: 20_000 });
  await expect(page.getByRole("button", { name: "Cancel job" })).toHaveCount(0);

  await page.goto("/jobs");
  const row = page.getByRole("row").filter({ hasText: "make test" });
  await expect(row).toContainText("canceled");
  await expect(row).toContainText(template);
  await page.screenshot({ path: "test-results/screenshots/jobs.png", fullPage: true });
});
