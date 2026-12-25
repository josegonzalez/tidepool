// The CLI's side of tidepool login (#270), for specs that approve it in
// the browser: startCLI(request, options) registers a request as the CLI
// does, and collect() gets its token.
import crypto from "node:crypto";
import { expect } from "./fixtures.mjs";

const secret = () => crypto.randomBytes(32).toString("base64url");

export async function startCLI(request, { port, scope = "vm_control", client = "dana-laptop" } = {}) {
  const verifier = secret();
  const state = port ? secret() : undefined;
  // An address of its own, as each address has few requests waiting.
  const headers = { "X-Forwarded-For": "198.51.100." + crypto.randomInt(1, 255) };
  const answer = await request.post("/api/cli-login", {
    headers,
    data: {
      device: !port,
      client,
      scope,
      code_challenge: crypto.createHash("sha256").update(verifier).digest("base64url"),
      port,
      state,
    },
  });
  expect(answer.status()).toBe(201);
  const { id, user_code: userCode, check_code: checkCode } = await answer.json();
  const collect = (code) => request.post(`/api/cli-login/${id}/token`, { headers, data: { code_verifier: verifier, code } });
  return { id, userCode, checkCode, state, collect };
}
