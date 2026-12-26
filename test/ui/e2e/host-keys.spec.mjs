// Host keys on the needs attention page (#119): a server that presents
// a host key its agent didn't report waits on the page until an admin
// accepts or dismisses the key. The uitest build's hook stands in for
// the agent's report and the gateway's connection.
import crypto from "node:crypto";
import { test, expect, publicKey } from "../join.mjs";
import { serverMember, createServer, waitForState } from "../servers.mjs";
import { attempt } from "../fixtures.mjs";

// fingerprint is the key's SHA256 fingerprint, as OpenSSH prints it.
function fingerprint(line) {
  const blob = Buffer.from(line.split(" ")[1], "base64");
  return "SHA256:" + crypto.createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
}

// present has the server present key to the gateway, after its agent
// reported report, when given.
async function present(request, id, key, report = "") {
  const answer = await request.post(`/test/vms/${id}/host-key`, { form: { present: key, report } });
  expect(answer.status()).toBe(204);
}

const keyRow = (page, key) =>
  page.locator("tr[data-host-key]").filter({ has: page.locator("[data-fingerprint]", { hasText: fingerprint(key) }) });

// decision is the part of a row that decides about key.
const decision = (page, key) =>
  page.locator("[data-decision]").filter({ has: page.locator("[data-fingerprint]", { hasText: fingerprint(key) }) });

test("accepting and dismissing host keys", async ({ page, request, join }) => {
  const { member, template } = await serverMember(join, request);
  const name = attempt("keys-" + crypto.randomBytes(3).toString("hex")).slice(0, 32);
  const vm = await createServer(member, { name, template, region: "nyc3" });
  await waitForState(member, vm.id, "bootstrapping");
  await member.page.close();

  // Its agent reported one key; the server presents another, then one
  // more before an admin looks.
  const pinned = publicKey("root@" + name);
  const changed = publicKey("root@" + name);
  const other = publicKey("root@" + name);
  await present(request, vm.id, changed, pinned);
  await present(request, vm.id, other);

  await page.goto("/admin/needs-attention");
  const card = page.locator("section[data-host-keys]");
  await expect(card.getByRole("heading", { name: /Host keys/ })).toBeVisible();
  const row = keyRow(page, changed);
  await expect(row).toContainText("host key changed");
  await expect(row).toContainText(name);
  await expect(row).toContainText(fingerprint(pinned));
  await expect(row).toContainText("ssh-ed25519");
  // One row has both keys, each with its own decision.
  await expect(row).toContainText(fingerprint(other));
  await expect(card.locator("tr[data-host-key]").filter({ hasText: name })).toHaveCount(1);
  await expect(card).toContainText("ssh-keygen -lf");
  await row.scrollIntoViewIfNeeded();
  await page.screenshot({ path: "test-results/screenshots/needs-attention-host-keys.png", fullPage: true });

  // Accepting asks first, then pins the key in place of the reported one.
  let asked = "";
  page.once("dialog", (dialog) => {
    asked = dialog.message();
    dialog.accept();
  });
  await decision(page, changed).getByRole("button", { name: "Accept" }).click();
  await expect(page).toHaveURL(/\/admin\/needs-attention\?done=accepted$/);
  expect(asked).toContain(`Pin ${fingerprint(changed)} for ${name}?`);
  await expect(page.getByRole("status")).toContainText("The host key is pinned.");
  await expect(decision(page, changed)).toHaveCount(0);
  let keys = (await (await request.get(`/api/vms/${vm.id}/host-keys`)).json()).items;
  expect(keys.filter((k) => k.state === "pinned").map((k) => k.fingerprint)).toEqual([fingerprint(changed)]);

  // Dismissing drops the other without pinning it.
  page.once("dialog", (dialog) => dialog.accept());
  await decision(page, other).getByRole("button", { name: "Dismiss" }).click();
  await expect(page).toHaveURL(/\?done=dismissed$/);
  await expect(page.getByRole("status")).toContainText("The host key is dismissed.");
  await expect(keyRow(page, other)).toHaveCount(0);
  keys = (await (await request.get(`/api/vms/${vm.id}/host-keys`)).json()).items;
  expect(keys.map((k) => k.state)).toEqual(["pinned"]);
});
