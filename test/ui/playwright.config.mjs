// Playwright config for the UI browser tests (`mise run test:ui`). It
// builds the real binary and starts `tidepool server` with a temporary
// data directory on a free port in 8200-8299, and runs the specs in e2e/
// against it in Chromium. See docs/development.md.
import { defineConfig, devices } from "@playwright/test";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { adminState, temporaryPassword } from "./accounts.mjs";

const CI = Boolean(process.env.CI);
const root = path.resolve(import.meta.dirname, "../..");

// Workers load this file again; the environment carries the first load's
// ports and data directory to them, so every process agrees. The data
// directory is removed by global-teardown.mjs.
if (!process.env.TIDEPOOL_UI_PORT) {
  process.env.TIDEPOOL_UI_PORT = String(await freePort());
}
if (!process.env.TIDEPOOL_UI_SSH_PORT) {
  // The SSH gateway (server.ssh_listen) can't be turned off; it gets a
  // free port of its own so it never clashes with anything.
  process.env.TIDEPOOL_UI_SSH_PORT = String(await freePort([Number(process.env.TIDEPOOL_UI_PORT)]));
}
if (!process.env.TIDEPOOL_UI_AGENT_PORT) {
  // The agent listener (server.agent_listen) gets a free port too.
  process.env.TIDEPOOL_UI_AGENT_PORT = String(
    await freePort([Number(process.env.TIDEPOOL_UI_PORT), Number(process.env.TIDEPOOL_UI_SSH_PORT)]),
  );
}
if (!process.env.TIDEPOOL_UI_DATA) {
  process.env.TIDEPOOL_UI_DATA = fs.mkdtempSync(path.join(os.tmpdir(), "tidepool-ui-"));
  // An empty configuration file, so nothing outside the run is read.
  fs.writeFileSync(path.join(process.env.TIDEPOOL_UI_DATA, "tidepool.yml"), "");
}
const port = process.env.TIDEPOOL_UI_PORT;
const bin = path.join(root, "tmp", "ui-test", "tidepool");

// freePort returns a port in 8200-8299 that nothing listens on and that
// isn't in taken.
async function freePort(taken = []) {
  const start = 8200 + Math.floor(Math.random() * 100);
  for (let i = 0; i < 100; i++) {
    const p = 8200 + ((start - 8200 + i) % 100);
    if (taken.includes(p)) {
      continue;
    }
    const ok = await new Promise((resolve) => {
      const srv = net.createServer();
      srv.once("error", () => resolve(false));
      srv.listen(p, "127.0.0.1", () => srv.close(() => resolve(true)));
    });
    if (ok) {
      return p;
    }
  }
  throw new Error("no free port in 8200-8299");
}

export default defineConfig({
  testDir: "./e2e",
  globalTeardown: "./global-teardown.mjs",
  outputDir: "test-results/artifacts",
  fullyParallel: true,
  forbidOnly: CI,
  retries: CI ? 1 : 0,
  // One per core of CI's runners: a test spends much of its time waiting.
  workers: CI ? 4 : undefined,
  reporter: [["list"], ["html", { outputFolder: "playwright-report", open: "never" }]],
  timeout: 30_000,
  expect: { timeout: 5_000 },
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    // Recording a trace of every test took a quarter of the suite's time on
    // CI, so there only a failed test's retry records one.
    trace: CI ? "on-first-retry" : "retain-on-failure",
    locale: "en-US",
    timezoneId: "UTC",
  },
  projects: [
    // Signs in as the bootstrap admin once and saves the session for the
    // other specs.
    { name: "setup", testMatch: /.*\.setup\.mjs/ },
    {
      name: "chromium",
      dependencies: ["setup"],
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 900 }, storageState: adminState() },
    },
  ],
  webServer: {
    // The uitest tag adds the routes specs publish activity with
    // (commands/uitest.go); release builds never have them.
    command: `go build -tags uitest -o "${bin}" ./cmd/tidepool && exec "${bin}" server`,
    cwd: root,
    url: `http://127.0.0.1:${port}/healthz`,
    env: {
      TIDEPOOL_CONFIG: path.join(process.env.TIDEPOOL_UI_DATA, "tidepool.yml"),
      TIDEPOOL_STORAGE_DATA_DIR: path.join(process.env.TIDEPOOL_UI_DATA, "data"),
      TIDEPOOL_SERVER_HTTP_LISTEN: `127.0.0.1:${port}`,
      TIDEPOOL_SERVER_METRICS_LISTEN: "off",
      TIDEPOOL_SERVER_SSH_LISTEN: `127.0.0.1:${process.env.TIDEPOOL_UI_SSH_PORT}`,
      TIDEPOOL_SERVER_AGENT_LISTEN: `127.0.0.1:${process.env.TIDEPOOL_UI_AGENT_PORT}`,
      // Previews (e2e/previews.spec.mjs): their links have the public
      // URL's scheme and port, and browsers resolve every name under
      // localhost to this machine.
      TIDEPOOL_SERVER_PUBLIC_URL: `http://127.0.0.1:${port}`,
      TIDEPOOL_USERS_PREVIEW_DOMAIN: "preview.localhost",
      // The admin signs in with this password first and must change it;
      // see e2e/auth.setup.mjs.
      TIDEPOOL_AUTH_BOOTSTRAP_ADMIN: `admin:${temporaryPassword}`,
      // Proxy-header sign-in from this machine, for the specs that stand
      // in for an auth proxy by sending the header (e2e/proxylink.spec.mjs);
      // requests without it sign in as before.
      TIDEPOOL_AUTH_PROXY_USER_HEADER: "X-Forwarded-User",
      TIDEPOOL_AUTH_PROXY_TRUSTED_PROXIES: "127.0.0.1",
      // A rotated SSH CA key may sign at once, so the keys spec can take
      // the activate step without waiting an hour.
      TIDEPOOL_KEYS_ROTATION_SSH_CA_PUBLISH: "off",
      // Object storage, so sync home templates can make servers
      // (e2e/sync.spec.mjs). Nothing listens there: the spec stands in
      // for the agent, and the control server's measuring of a push
      // fails and is logged.
      TIDEPOOL_STORAGE_OBJECT_STORAGE_ENDPOINT: "http://127.0.0.1:9",
      TIDEPOOL_STORAGE_OBJECT_STORAGE_BUCKET: "homes",
      TIDEPOOL_STORAGE_OBJECT_STORAGE_ACCESS_KEY_ID: "ui-test",
      TIDEPOOL_STORAGE_OBJECT_STORAGE_SECRET_ACCESS_KEY: "ui-test-secret",
      // Templates must name a declared provider. Its script, provider.sh,
      // makes no instances but answers like one that does, so servers
      // created in the UI move through their states. Its list reports
      // the instances in UI_LIST_FILE, which the needs attention spec
      // writes to make drift.
      TIDEPOOL_PROVIDERS_ALLOWED_ENV: "AWS_SECRET_ACCESS_KEY,API_TOKEN",
      TIDEPOOL_PROVIDERS: JSON.stringify([
        {
          name: "docker",
          type: "script",
          script: { path: path.join(import.meta.dirname, "provider.sh") },
          env: { UI_LIST_FILE: path.join(process.env.TIDEPOOL_UI_DATA, "ui-list") },
        },
        // The same script with volumes, for the volumes spec.
        {
          name: "volumes",
          type: "script",
          script: { path: path.join(import.meta.dirname, "provider.sh") },
          env: { UI_VOLUMES: "1" },
        },
      ]),
    },
    reuseExistingServer: false,
    timeout: 180_000,
    stdout: "ignore",
    stderr: "pipe",
  },
});
