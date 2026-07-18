import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { parseWrappedIdentity, unwrapWrappedIdentityWithPrf } from "../dist/index.js";

const require = createRequire(import.meta.url);
const cjs = require("../dist/index.cjs");
const pkvaultIdentity = require("../../../apps/pkvault/src/identity.js");
const vector = JSON.parse(readFileSync(new URL("../vectors/identity-prf-v1.json", import.meta.url), "utf8"));
const blob = () => new Uint8Array(Buffer.from(vector.blob, "base64"));
const credentialId = new Uint8Array(Buffer.from(vector.credentialId, "base64"));
const prfOutput = new Uint8Array(Buffer.from(vector.prfOutput, "hex"));
const scalar = Buffer.from(vector.scalar, "hex");
const throwsCode = (fn, code) => assert.throws(fn, (error) => {
  assert.equal(error.code, code, error.message);
  return true;
});

test("browser and Node artifacts open a frozen pkvault PRF identity blob", () => {
  for (const api of [{ parseWrappedIdentity, unwrapWrappedIdentityWithPrf }, cjs]) {
    const parsed = api.parseWrappedIdentity(blob());
    assert.equal(parsed.label, "vector");
    assert.equal(parsed.wraps[0].type, "prf");
    assert.equal(parsed.wraps[0].rpId, "links.example.test");
    const opened = api.unwrapWrappedIdentityWithPrf({ blob: blob(), credentialId, prfOutput });
    assert.deepEqual(Buffer.from(opened.secretKey), scalar);
    opened.secretKey.fill(0);
  }
});

test("the independent pkvault implementation opens the package vector", () => {
  const parsed = pkvaultIdentity.parseBlob(Buffer.from(blob()));
  assert.deepEqual(pkvaultIdentity.unwrapWithPrf(parsed, Buffer.from(credentialId), Buffer.from(prfOutput)), scalar);
});

test("wrong PRF output, credential substitution, and blob tampering fail closed", () => {
  const wrongPrf = new Uint8Array(prfOutput);
  wrongPrf[0] ^= 1;
  throwsCode(() => unwrapWrappedIdentityWithPrf({ blob: blob(), credentialId, prfOutput: wrongPrf }), "E_IDENTITY_KEK");
  throwsCode(() => unwrapWrappedIdentityWithPrf({ blob: blob(), credentialId: Uint8Array.of(1, 2, 3), prfOutput }), "E_IDENTITY_NO_WRAP");

  const text = new TextDecoder().decode(blob());
  const lines = text.trimEnd().split("\n");
  const parts = lines.at(-1).split(" ");
  parts[6] = `${parts[6][0] === "A" ? "B" : "A"}${parts[6].slice(1)}`;
  lines[lines.length - 1] = parts.join(" ");
  const tampered = new TextEncoder().encode(`${lines.join("\n")}\n`);
  throwsCode(() => unwrapWrappedIdentityWithPrf({ blob: tampered, credentialId, prfOutput }), "E_IDENTITY_KEK");
});

test("identity blob parsing is strict and version-dispatched", () => {
  throwsCode(() => parseWrappedIdentity(blob().subarray(0, -1)), "E_IDENTITY_PARSE");
  const noncanonical = new TextEncoder().encode(new TextDecoder().decode(blob()).replace(vector.credentialId, `${vector.credentialId.slice(0, -1)}A`));
  throwsCode(() => parseWrappedIdentity(noncanonical), "E_IDENTITY_PARSE");
  const future = new TextEncoder().encode(new TextDecoder().decode(blob()).replace("pkvault-identity 1", "pkvault-identity 2"));
  throwsCode(() => parseWrappedIdentity(future), "E_IDENTITY_VERSION");
});
