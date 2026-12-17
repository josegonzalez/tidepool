// Removes the temporary data directory playwright.config.mjs made for the
// run's server.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export default function globalTeardown() {
  const dir = process.env.TIDEPOOL_UI_DATA;
  // Only ever a directory the config made under the system's temp dir.
  if (dir && path.dirname(dir) === path.resolve(os.tmpdir()) && path.basename(dir).startsWith("tidepool-ui-")) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
