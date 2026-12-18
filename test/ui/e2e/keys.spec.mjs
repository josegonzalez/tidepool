// The keys page (#127): a rotation's three steps behind confirmations.
// The run's server lets a rotated SSH CA key sign at once
// (playwright.config.mjs), so the spec can activate it; its retire delay
// is the real 61 minutes, so the page says when retiring is allowed.
// Other keys keep their publish periods. A retry finds the steps an
// earlier attempt took, which can't be undone within the run, and
// carries on from there.
import { test, expect } from "../join.mjs";

const card = (page, slug) => page.locator(`section[data-key="${slug}"]`);

test("rotating the SSH CA and cancelling an OIDC rotation", async ({ page }) => {
  await page.goto("/admin/keys");
  await expect(page.getByRole("link", { name: "Keys", exact: true })).toHaveAttribute("aria-current", "page");
  const ssh = card(page, "ssh-ca");
  await expect(ssh.getByRole("heading", { name: "SSH CA" })).toBeVisible();
  await expect(card(page, "tls-ca")).toContainText("Publish period 1h; retire delay 24h 5m");
  // The TLS CA can't be replaced at once, so it has no such button.
  await expect(card(page, "tls-ca").getByRole("button", { name: "Replace now" })).toHaveCount(0);

  // Rotate, confirming: a next key is published, and may sign at once.
  if ((await ssh.locator('tr[data-state="retiring"], tr[data-state="next"]').count()) === 0) {
    const generations = await ssh.locator("tbody tr").count();
    let asked = "";
    page.once("dialog", (dialog) => {
      asked = dialog.message();
      dialog.accept();
    });
    await ssh.getByRole("button", { name: "Rotate", exact: true }).click();
    await expect(page).toHaveURL(/\/admin\/keys\?done=rotated$/);
    expect(asked).toContain("Rotate the SSH CA?");
    await expect(page.getByRole("status")).toContainText("A next key is published.");
    await expect(ssh.locator("tbody tr")).toHaveCount(generations + 1);
  }
  if ((await ssh.locator('tr[data-state="next"]').count()) === 1) {
    await page.screenshot({ path: "test-results/screenshots/keys-next.png", fullPage: true });
    // Activate: the old key is retiring.
    page.once("dialog", (dialog) => dialog.accept());
    await ssh.getByRole("button", { name: "Activate" }).click();
    await expect(page).toHaveURL(/\/admin\/keys\?done=activated$/);
  }
  // The page says when the retiring key may retire.
  await expect(ssh.locator('tr[data-state="retiring"]')).toHaveCount(1);
  await expect(ssh.locator('[data-allowed="retire"]')).toContainText("Retire from");
  await expect(ssh.getByRole("button", { name: "Rotate", exact: true })).toHaveCount(0);
  await page.screenshot({ path: "test-results/screenshots/keys-retiring.png", fullPage: true });

  const oidc = card(page, "oidc");
  if ((await oidc.locator('tr[data-state="next"]').count()) === 1) {
    // Left by an earlier attempt.
    page.once("dialog", (dialog) => dialog.accept());
    await oidc.getByRole("button", { name: "Cancel" }).click();
    await expect(page).toHaveURL(/\/admin\/keys\?done=cancelled$/);
  }
  // Dismissing a confirmation takes no step.
  page.once("dialog", (dialog) => dialog.dismiss());
  await oidc.getByRole("button", { name: "Rotate", exact: true }).click();
  await expect(oidc.locator('tr[data-state="next"]')).toHaveCount(0);
  // An OIDC rotation waits its publish period, and can be cancelled.
  page.once("dialog", (dialog) => dialog.accept());
  await oidc.getByRole("button", { name: "Rotate", exact: true }).click();
  await expect(oidc.locator('[data-allowed="activate"]')).toContainText("Activate from");
  page.once("dialog", (dialog) => dialog.accept());
  await oidc.getByRole("button", { name: "Cancel" }).click();
  await expect(page).toHaveURL(/\/admin\/keys\?done=cancelled$/);
  await expect(oidc.locator('tr[data-state="next"]')).toHaveCount(0);
});
