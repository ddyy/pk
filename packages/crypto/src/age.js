import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha256.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { allZero, bytes, concat, decodeBase64, EMPTY, encodeBase64, equal, utf8 } from "./bytes.js";
import { decodeBech32, encodeBech32 } from "./bech32.js";
import { fail } from "./error.js";

const VERSION_LINE = "age-encryption.org/v1";
const AGE_X25519_INFO = utf8("age-encryption.org/v1/X25519");
const AGE_HEADER_INFO = utf8("header");
const ZERO_NONCE = new Uint8Array(12);

const random = (length) => randomBytes(length);

export function parseRecipient(recipient) {
  if (typeof recipient !== "string" || recipient !== recipient.toLowerCase()) fail("E_RECIPIENT", "recipient must be canonical lowercase age Bech32");
  const decoded = decodeBech32(recipient);
  if (!decoded || decoded.hrp !== "age" || decoded.data.length !== 32 || encodeBech32("age", decoded.data) !== recipient)
    fail("E_RECIPIENT", "invalid X25519 age recipient");
  return decoded.data;
}

export function parseIdentity(identity) {
  if (typeof identity !== "string" || (identity !== identity.toUpperCase() && identity !== identity.toLowerCase()))
    fail("E_IDENTITY", "identity must use uniform Bech32 case");
  const decoded = decodeBech32(identity);
  if (!decoded || decoded.hrp !== "age-secret-key-" || decoded.data.length !== 32 || encodeBech32("age-secret-key-", decoded.data) !== identity.toLowerCase())
    fail("E_IDENTITY", "invalid X25519 age identity");
  return decoded.data;
}

export function recipientFromIdentity(identity) {
  return encodeBech32("age", x25519.getPublicKey(parseIdentity(identity)));
}

export function formatRecipient(publicKey) {
  return encodeBech32("age", bytes(publicKey, 32, "publicKey"));
}

export function formatIdentity(secretKey) {
  return encodeBech32("age-secret-key-", bytes(secretKey, 32, "secretKey")).toUpperCase();
}

export function publicKeyFromSecretKey(secretKey) {
  return x25519.getPublicKey(bytes(secretKey, 32, "secretKey"));
}

export function createRecipientIdentity() {
  return createRecipientIdentityFromSecret(random(32));
}

export function createRecipientIdentityFromSecret(secretKey) {
  const scalar = bytes(secretKey, 32, "secretKey");
  return { identity: formatIdentity(scalar), recipient: formatRecipient(publicKeyFromSecretKey(scalar)) };
}

function parseHeader(header) {
  bytes(header);
  let position = 0;
  const line = () => {
    const newline = header.indexOf(0x0a, position);
    if (newline === -1) fail("E_AGE_HEADER_PARSE", "truncated age header");
    const value = new TextDecoder("utf-8", { fatal: true }).decode(header.subarray(position, newline));
    position = newline + 1;
    return value;
  };

  let version;
  try { version = line(); }
  catch (error) { if (error?.code) throw error; fail("E_AGE_HEADER_PARSE", "age header is not valid UTF-8"); }
  if (version !== VERSION_LINE) fail("E_AGE_HEADER_VERSION", "unsupported age header version");

  const stanzas = [];
  for (;;) {
    let current;
    try { current = line(); }
    catch (error) { if (error?.code) throw error; fail("E_AGE_HEADER_PARSE", "age header is not valid UTF-8"); }
    if (current.startsWith("--- ")) {
      const mac = decodeBase64(current.slice(4));
      if (!mac || mac.length !== 32 || position !== header.length) fail("E_AGE_HEADER_PARSE", "invalid age header MAC line");
      const markerEnd = position - current.length - 1 + 3;
      return { stanzas, mac, authenticated: header.subarray(0, markerEnd) };
    }
    if (!current.startsWith("-> ")) fail("E_AGE_HEADER_PARSE", "invalid age recipient stanza");
    const args = current.slice(3).split(" ");
    if (args.some((arg) => arg.length === 0)) fail("E_AGE_HEADER_PARSE", "invalid age recipient arguments");
    const bodyLines = [];
    for (;;) {
      let bodyLine;
      try { bodyLine = line(); }
      catch (error) { if (error?.code) throw error; fail("E_AGE_HEADER_PARSE", "age header is not valid UTF-8"); }
      if (!/^[A-Za-z0-9+/]*$/.test(bodyLine) || bodyLine.length > 64) fail("E_AGE_HEADER_PARSE", "invalid age stanza body");
      bodyLines.push(bodyLine);
      if (bodyLine.length < 64) break;
    }
    const body = decodeBase64(bodyLines.join(""));
    if (!body) fail("E_AGE_HEADER_PARSE", "non-canonical age stanza body");
    stanzas.push({ args, body });
  }
}

function encryptAgeHeader(fileKey, recipients, rng) {
  bytes(fileKey, 16, "fileKey");
  if (!Array.isArray(recipients) || recipients.length === 0) fail("E_RECIPIENT", "at least one recipient is required");
  let text = `${VERSION_LINE}\n`;
  for (const recipient of recipients) {
    const recipientPublic = typeof recipient === "string" ? parseRecipient(recipient) : bytes(recipient, 32, "recipient");
    const ephemeralSecret = rng(32);
    bytes(ephemeralSecret, 32, "random output");
    let shared;
    let wrapKey;
    try {
      const ephemeralPublic = x25519.getPublicKey(ephemeralSecret);
      try { shared = x25519.getSharedSecret(ephemeralSecret, recipientPublic); }
      catch { fail("E_RECIPIENT", "recipient is a low-order X25519 point"); }
      if (allZero(shared)) fail("E_RECIPIENT", "recipient is a low-order X25519 point");
      wrapKey = hkdf(sha256, shared, concat(ephemeralPublic, recipientPublic), AGE_X25519_INFO, 32);
      const wrapped = chacha20poly1305(wrapKey, ZERO_NONCE).encrypt(fileKey);
      text += `-> X25519 ${encodeBase64(ephemeralPublic)}\n${encodeBase64(wrapped)}\n`;
    } finally {
      ephemeralSecret.fill(0);
      shared?.fill(0);
      wrapKey?.fill(0);
    }
  }
  text += "---";
  const authenticated = utf8(text);
  const macKey = hkdf(sha256, fileKey, EMPTY, AGE_HEADER_INFO, 32);
  try {
    const mac = hmac(sha256, macKey, authenticated);
    return utf8(`${text} ${encodeBase64(mac)}\n`);
  } finally { macKey.fill(0); }
}

function decryptAgeHeader(header, identity) {
  const ownsScalar = typeof identity === "string";
  const scalar = ownsScalar ? parseIdentity(identity) : bytes(identity, 32, "identity");
  let fileKey = null;
  let authenticated = false;
  try {
    const parsed = parseHeader(header);
    if (parsed.stanzas.length === 0) fail("E_AGE_HEADER_PARSE", "age header has no recipients");
    const recipientPublic = x25519.getPublicKey(scalar);
    for (const stanza of parsed.stanzas) {
      if (stanza.args[0] !== "X25519") fail("E_AGE_HEADER_RECIPIENT", "foreign recipient stanza is not supported");
      if (stanza.args.length !== 2 || stanza.body.length !== 32) fail("E_AGE_HEADER_PARSE", "invalid X25519 stanza");
      const ephemeralPublic = decodeBase64(stanza.args[1]);
      if (!ephemeralPublic || ephemeralPublic.length !== 32) fail("E_AGE_HEADER_PARSE", "invalid X25519 ephemeral share");
    }
    for (const stanza of parsed.stanzas) {
      const ephemeralPublic = decodeBase64(stanza.args[1]);
      let shared;
      let wrapKey;
      try {
        try { shared = x25519.getSharedSecret(scalar, ephemeralPublic); }
        catch { continue; }
        if (allZero(shared)) continue;
        wrapKey = hkdf(sha256, shared, concat(ephemeralPublic, recipientPublic), AGE_X25519_INFO, 32);
        try {
          const candidate = chacha20poly1305(wrapKey, ZERO_NONCE).decrypt(stanza.body);
          if (candidate.length === 16) { fileKey = candidate; break; }
          candidate.fill(0);
        } catch { /* stanza is for another identity */ }
      } finally {
        shared?.fill(0);
        wrapKey?.fill(0);
      }
    }
    if (!fileKey) fail("E_WRONG_RECIPIENT", "identity does not match this file envelope");
    const macKey = hkdf(sha256, fileKey, EMPTY, AGE_HEADER_INFO, 32);
    const expectedMac = hmac(sha256, macKey, parsed.authenticated);
    try {
      if (!equal(expectedMac, parsed.mac)) fail("E_ENVELOPE_AUTH", "age header authentication failed");
      authenticated = true;
      return fileKey;
    } finally {
      macKey.fill(0);
      expectedMac.fill(0);
    }
  } finally {
    if (ownsScalar) scalar.fill(0);
    if (!authenticated) fileKey?.fill(0);
  }
}

export const ageHeader = Object.freeze({
  seal: (fileKey, recipients) => encryptAgeHeader(fileKey, recipients, random),
  open: decryptAgeHeader,
});

export const ageInternals = Object.freeze({ encryptAgeHeader, decryptAgeHeader });
