import { gcm } from "@noble/ciphers/aes.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha256.js";
import { bytes, concat, decodeBase64, equal, utf8 } from "./bytes.js";
import { parseRecipient, publicKeyFromSecretKey } from "./age.js";
import { fail } from "./error.js";

const LABEL = /^[a-z0-9-]{1,32}$/;
const RP_ID = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const KEK_INFO = utf8("pkvault/kek/prf/v1");
const AAD_PREFIX = utf8("pkvault/identity/v1");
const ZERO = Uint8Array.of(0);

function identityFailure(message) {
  fail("E_IDENTITY_PARSE", message);
}

function base64(value, name) {
  const decoded = decodeBase64(value, { padding: true });
  if (decoded === null) identityFailure(`non-canonical base64 in ${name}`);
  return decoded;
}

export function parseWrappedIdentity(blob) {
  bytes(blob, undefined, "blob");
  if (blob.includes(0x0d)) identityFailure("CR byte present");
  if (blob.length === 0 || blob[blob.length - 1] !== 0x0a) identityFailure("missing final LF");
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(blob); }
  catch { identityFailure("not valid UTF-8"); }
  const lines = text.split("\n");
  lines.pop();
  const version = /^#! pkvault-identity ([0-9]+)$/u.exec(lines[0] ?? "");
  if (version === null || !/^[1-9][0-9]*$/u.test(version[1])) identityFailure("first line is not an identity version line");
  if (version[1] !== "1") fail("E_IDENTITY_VERSION", `upgrade required: blob is pkvault-identity ${version[1]}`);
  const label = (lines[1] ?? "").startsWith("#! label: ") ? lines[1].slice(10) : "";
  const recipient = (lines[2] ?? "").startsWith("#! recipient: ") ? lines[2].slice(14) : "";
  if (!LABEL.test(label)) identityFailure("bad or missing label");
  let publicKey;
  try { publicKey = parseRecipient(recipient); }
  catch { identityFailure("bad or missing recipient"); }
  if (lines[3] !== "") identityFailure("missing blank separator");

  const wraps = [];
  let usable = 0;
  for (let index = 4; index < lines.length; index += 1) {
    const line = lines[index];
    const parts = line.split(" ");
    if (parts[0] !== "wrap" || parts.length < 2) identityFailure(`line ${index + 1}: not a wrap line`);
    if (parts[1] === "prf") {
      if (parts.length !== 7) identityFailure(`line ${index + 1}: prf wrap needs 5 fields`);
      const rpId = parts[3];
      if (!RP_ID.test(rpId) || rpId.includes("..")) identityFailure(`line ${index + 1}: bad rp-id`);
      const credentialId = base64(parts[2], "cred-id");
      const prfSalt = base64(parts[4], "prf-salt");
      const nonce = base64(parts[5], "nonce");
      const ciphertext = base64(parts[6], "ct");
      if (prfSalt.length !== 32 || nonce.length !== 12 || ciphertext.length < 16) identityFailure(`line ${index + 1}: bad field lengths`);
      wraps.push({ type: "prf", credentialId, rpId, prfSalt, nonce, ciphertext });
      usable += 1;
    } else if (parts[1] === "recovery") {
      if (parts.length !== 6) identityFailure(`line ${index + 1}: recovery wrap needs 4 fields`);
      const logN = /^[1-9][0-9]?$/u.test(parts[3]) ? Number(parts[3]) : Number.NaN;
      const scryptSalt = base64(parts[2], "scrypt-salt");
      const nonce = base64(parts[4], "nonce");
      const ciphertext = base64(parts[5], "ct");
      if (!Number.isInteger(logN) || logN < 10 || logN > 17) fail("E_IDENTITY_SCRYPT_PARAM", `line ${index + 1}: logN outside 10..17`);
      if (scryptSalt.length !== 16 || nonce.length !== 12 || ciphertext.length < 16) identityFailure(`line ${index + 1}: bad field lengths`);
      wraps.push({ type: "recovery", scryptSalt, logN, nonce, ciphertext });
      usable += 1;
    } else {
      wraps.push({ type: "unknown", wrapType: parts[1], raw: line });
    }
  }
  if (wraps.length === 0) fail("E_IDENTITY_NO_WRAP", "blob contains no wraps");
  if (usable === 0) fail("E_IDENTITY_NO_WRAP", "no usable wraps (all are newer versions — upgrade required)");
  return { version: 1, label, recipient, publicKey, wraps };
}

export function unwrapWrappedIdentityWithPrf({ blob, credentialId, prfOutput }) {
  bytes(credentialId, undefined, "credentialId");
  bytes(prfOutput, 32, "prfOutput");
  const parsed = parseWrappedIdentity(blob);
  const wrap = parsed.wraps.find((candidate) => candidate.type === "prf" && equal(candidate.credentialId, credentialId));
  if (wrap === undefined) fail("E_IDENTITY_NO_WRAP", "no prf wrap for that credential");
  const kek = hkdf(sha256, prfOutput, parsed.publicKey, KEK_INFO, 32);
  let secretKey;
  try {
    try {
      secretKey = gcm(kek, wrap.nonce, concat(AAD_PREFIX, ZERO, parsed.publicKey, utf8("prf"))).decrypt(wrap.ciphertext);
    } catch {
      fail("E_IDENTITY_KEK", "prf wrap did not open (wrong PRF output or tampered blob)");
    }
    if (secretKey.length !== 32 || !equal(publicKeyFromSecretKey(secretKey), parsed.publicKey)) {
      secretKey.fill(0);
      fail("E_IDENTITY_PUB_MISMATCH", "recovered identity does not match the blob recipient");
    }
    return { version: 1, label: parsed.label, recipient: parsed.recipient, secretKey };
  } finally {
    kek.fill(0);
  }
}
