// The warm pools page (#54): a template's pool shows with its target
// and the pool budget, linked from the admin sidebar, and a pool turned
// off is gone from it. The pool's only window keeps no servers, so no
// real pool server boots during the suite. Screenshots go to
// test-results/screenshots/.
import { test, expect, attempt } from "../fixtures.mjs";

test("an admin sees a template's warm pool", async ({ page, request }) => {
  const name = attempt("warm");
  const spec = { provider: "docker", image: "tidepool-go", regions: ["nyc3"], agent_install: "prebaked", pool: { mode: "schedule", schedule: ["daily 00:00-24:00 0"] } };
  const made = await request.post("/api/admin/templates", { data: { name, spec } });
  expect(made.status()).toBe(201);
  const { id } = await made.json();
  try {
    await page.goto("/admin/fleet");
    await page.getByRole("link", { name: "Warm pools" }).click();
    await expect(page).toHaveURL(/\/admin\/pools$/);
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Warm pools");
    await expect(page.locator("[data-pool-budget]")).toContainText("quotas.pool_budget_cents");
    const row = page.locator(`[data-pool="${id}"]`);
    await expect(row.getByRole("link", { name })).toHaveAttribute("href", `/admin/templates/${id}`);
    await expect(row.locator('[data-label="Mode"]')).toContainText("schedule");
    await expect(row.locator('[data-label="Region"]')).toHaveText("nyc3");
    await expect(row.locator('[data-label="Target"]')).toHaveText("0");
    await expect(row.locator('[data-label="Ready"]')).toHaveText("0");
    await expect(row.locator('[data-label="Booting"]')).toHaveText("0");
    await expect(row.locator('[data-label="State"]')).toHaveText("ready");
    await page.screenshot({ path: "test-results/screenshots/admin-pools-light-desktop.png", fullPage: true });

    // The pool's fields show in the template editor.
    await page.goto(`/admin/templates/${id}`);
    await expect(page.locator('select[name="f.pool.mode"]')).toHaveValue("schedule");
    await expect(page.getByLabel("schedule", { exact: true })).toHaveValue("daily 00:00-24:00 0");
  } finally {
    const off = await request.post(`/api/admin/templates/${id}/versions`, { data: { spec: { ...spec, pool: { mode: "off" } } } });
    expect(off.status()).toBe(201);
  }
  // Turned off with no servers, the pool is no longer listed.
  await page.goto("/admin/pools");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Warm pools");
  await expect(page.locator(`[data-pool="${id}"]`)).toHaveCount(0);
});
