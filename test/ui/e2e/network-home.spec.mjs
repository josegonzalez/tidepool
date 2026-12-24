// Network homes (#58): the server page's storage card says the home is a
// network home, and a temporary local home, as when the mount script
// kept failing, shows a warning at the top and in the card. The agent's
// network_mount step is reported through the uitest build's hook.
// Screenshots go to test-results/screenshots/.
import { test } from "../join.mjs";
import { expect } from "../fixtures.mjs";
import { serverMember, createServer, waitForState, agentConnected, reportStep } from "../servers.mjs";

const spec = { home: { mode: "network" }, home_network: { mount_script: "#!/bin/sh\nmount it\n", unreachable: "local" } };

test("a network home shows on the server page, and a temporary home warns", async ({ join, request }) => {
  const { member, template } = await serverMember(join, request, {}, spec);
  const { page } = member;

  const shared = await createServer(member, { template, region: "nyc3" });
  await waitForState(member, shared.id, "bootstrapping");
  await reportStep(request, shared.id, "network_mount", "succeeded", "mounted the network home", "network");
  await agentConnected(request, shared.id);
  await page.goto("/vms/" + shared.id);
  const storage = page.locator("[data-storage]");
  await expect(storage.locator("[data-network-home]")).toContainText("Your home is a network home");
  await expect(page.locator("[data-local-home]")).toHaveCount(0);

  const local = await createServer(member, { template, region: "nyc3" });
  await waitForState(member, local.id, "bootstrapping");
  await reportStep(request, local.id, "network_mount", "succeeded", "a temporary home", "local");
  await agentConnected(request, local.id);
  await page.goto("/vms/" + local.id);
  await expect(page.locator("[data-local-home]")).toContainText("Your network home couldn't be mounted");
  await expect(page.locator("[data-local-home-storage]")).toContainText("A temporary home on this server's own disk");
  await expect(page.locator("[data-network-home]")).toHaveCount(0);
  await page.screenshot({ path: "test-results/screenshots/server-local-home.png", fullPage: true });
});
