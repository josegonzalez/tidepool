// The accounts the browser tests sign in with. playwright.config.mjs
// starts the server with the bootstrap admin, and e2e/auth.setup.mjs
// replaces its temporary password with adminPassword.
import path from "node:path";

export const temporaryPassword = "a temporary password";
export const adminPassword = "the admin's own password";

// adminState returns the file with the signed-in admin's cookies, in the
// run's data directory.
export const adminState = () => path.join(process.env.TIDEPOOL_UI_DATA, "admin.json");
