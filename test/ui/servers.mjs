// Helpers for the specs that make servers. playwright.config.mjs declares
// the docker provider with provider.sh, which makes no instances but
// answers like a provider that does, so a server goes from pending to
// bootstrapping on its own; agentConnected stands in for its agent's
// tunnel opening, which makes it running.
import crypto from "node:crypto";
import { expect } from "./fixtures.mjs";

// serverMember joins a new developer (the join fixture) who may use a
// template of their own, made for them with the regions nyc3 and sfo3
// and the fields of spec, and returns the member and the template's name.
export async function serverMember(join, request, options = {}, spec = {}) {
  const suffix = crypto.randomBytes(4).toString("hex");
  const template = "go-dev-" + suffix;
  let answer = await request.post("/api/admin/templates", {
    data: {
      name: template,
      spec: { provider: "docker", image: "tidepool-go", regions: ["nyc3", "sfo3"], agent_install: "prebaked", ...spec },
    },
  });
  expect(answer.status()).toBe(201);
  answer = await request.post("/api/admin/permission-sets", {
    data: { name: "servers " + suffix, permissions: { templates: [template] } },
  });
  expect(answer.status()).toBe(201);
  const set = await answer.json();
  const member = await join(options);
  const me = await (await member.context.request.get("/api/me")).json();
  // Granting the set ends the member's event streams, which the htmx sse
  // extension logs as an error; leave the home page first.
  await member.page.goto("about:blank");
  answer = await request.put(`/api/users/${me.id}/permission-sets/${set.id}`);
  expect(answer.ok()).toBe(true);
  return { member, template };
}

// createServer creates a server through the API as the member's browser
// session and returns it.
export async function createServer(member, data) {
  const answer = await member.context.request.post("/api/vms", { data });
  expect(answer.status()).toBe(202);
  return (await answer.json()).vm;
}

// waitForState polls the API as the member until the server is in state.
export async function waitForState(member, id, state) {
  await expect
    .poll(async () => (await (await member.context.request.get("/api/vms/" + id)).json()).state, { timeout: 20_000 })
    .toBe(state);
}

// agentConnected tells the server that the server's agent connected, as
// an admin (the uitest build's hook).
export async function agentConnected(request, id) {
  const answer = await request.post(`/test/vms/${id}/agent`);
  expect(answer.status()).toBe(204);
}

// checkTimers runs the timers now, as an admin (the uitest build's
// hook), sending the warnings that are due.
export async function checkTimers(request) {
  const answer = await request.post("/test/timers");
  expect(answer.status()).toBe(204);
}

// reportStep reports a bootstrap step of the server's run, as an admin
// (the uitest build's hook): a progress line that changes no state, but
// for a network_mount step's home (network or local, §7.9.6).
export async function reportStep(request, id, step, status, detail = "", home = "") {
  const answer = await request.post(`/test/vms/${id}/step`, { form: { step, status, detail, home } });
  expect(answer.status()).toBe(204);
}

// recordSession records a shell session of the member's on the server
// (the uitest build's hook, which records it as the gateway would), or
// an sftp transfer when kind is "sftp", and returns it from the API.
export async function recordSession(member, id, kind = "") {
  const answer = await member.context.request.post(`/test/vms/${id}/session`, { form: { kind } });
  expect(answer.status()).toBe(204);
  const page = await (await member.context.request.get("/api/sessions?server=" + id)).json();
  expect(page.items.length).toBeGreaterThan(0);
  return page.items[0];
}
