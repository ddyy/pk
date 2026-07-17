"use strict";
// Tiny sync-bridge: spawned by resolveIdentity so synchronous CLI commands can
// consult the (async, socket-based) agent. Prints the agent's JSON reply.
// Usage: node agent-client.js <home> <request-json>
// e.g. request: {"op":"recipient"} or {"op":"unseal","sealed":"…","recipients":2}
const { agentRequest } = require("./agent");
let req;
try {
  req = JSON.parse(process.argv[3]);
} catch {
  process.stdout.write(JSON.stringify({ ok: false, code: "E_AGENT_PROTO", message: "agent-client needs a JSON request argument" }));
  process.exit(0);
}
agentRequest(process.argv[2], req)
  .then((r) => process.stdout.write(JSON.stringify(r)))
  .catch((e) => {
    process.stdout.write(JSON.stringify({ ok: false, code: e.code ?? "E_AGENT", message: e.message }));
    process.exit(0);
  });
