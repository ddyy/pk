var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/index.js
var index_exports = {};
__export(index_exports, {
  PkCryptoError: () => PkCryptoError,
  ageHeader: () => ageHeader,
  createFileEncryption: () => createFileEncryption,
  createRecipientIdentity: () => createRecipientIdentity,
  createRecipientIdentityFromSecret: () => createRecipientIdentityFromSecret,
  decryptChunk: () => decryptChunk,
  disposeEnvelope: () => disposeEnvelope,
  encryptChunk: () => encryptChunk,
  extractFileEnvelopeAgeHeader: () => extractFileEnvelopeAgeHeader,
  finalizeEnvelope: () => finalizeEnvelope,
  formatIdentity: () => formatIdentity,
  formatRecipient: () => formatRecipient,
  openFileEnvelope: () => openFileEnvelope,
  parseIdentity: () => parseIdentity,
  parseRecipient: () => parseRecipient,
  parseWrappedIdentity: () => parseWrappedIdentity,
  publicKeyFromSecretKey: () => publicKeyFromSecretKey,
  recipientFromIdentity: () => recipientFromIdentity,
  unwrapWrappedIdentityWithPrf: () => unwrapWrappedIdentityWithPrf
});
module.exports = __toCommonJS(index_exports);

// src/error.js
var PkCryptoError = class extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "PkCryptoError";
    this.code = code;
  }
};
var fail = (code, message) => {
  throw new PkCryptoError(code, message);
};

// src/age.js
var import_chacha = require("@noble/ciphers/chacha.js");
var import_ed25519 = require("@noble/curves/ed25519.js");
var import_hkdf = require("@noble/hashes/hkdf.js");
var import_hmac = require("@noble/hashes/hmac.js");
var import_sha256 = require("@noble/hashes/sha256.js");
var import_utils = require("@noble/hashes/utils.js");

// src/bytes.js
var BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var BASE64_VALUE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64.length; i++) BASE64_VALUE[BASE64.charCodeAt(i)] = i;
var EMPTY = new Uint8Array(0);
var utf8 = (value) => new TextEncoder().encode(value);
function bytes(value, length, name = "value") {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  if (length !== void 0 && value.length !== length) throw new TypeError(`${name} must be ${length} bytes`);
  return value;
}
function concat(...parts) {
  const length = parts.reduce((sum, part) => sum + bytes(part).length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
function equal(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
function allZero(value) {
  let acc = 0;
  for (const byte of value) acc |= byte;
  return acc === 0;
}
function u32(value) {
  if (!Number.isInteger(value) || value < 0 || value > 4294967295) throw new RangeError("value is not a uint32");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}
function u64(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError("value is not a non-negative safe integer");
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  const big = BigInt(value);
  view.setUint32(0, Number(big >> 32n), false);
  view.setUint32(4, Number(big & 0xffffffffn), false);
  return out;
}
function readU32(value, offset) {
  if (offset < 0 || offset + 4 > value.length) throw new RangeError("truncated uint32");
  return new DataView(value.buffer, value.byteOffset + offset, 4).getUint32(0, false);
}
function readU64(value, offset) {
  if (offset < 0 || offset + 8 > value.length) throw new RangeError("truncated uint64");
  const view = new DataView(value.buffer, value.byteOffset + offset, 8);
  const big = BigInt(view.getUint32(0, false)) << 32n | BigInt(view.getUint32(4, false));
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("uint64 exceeds JavaScript safe integer range");
  return Number(big);
}
function encodeBase64(value, { padding = false } = {}) {
  bytes(value);
  let out = "";
  for (let i = 0; i < value.length; i += 3) {
    const a = value[i];
    const haveB = i + 1 < value.length;
    const haveC = i + 2 < value.length;
    const b = haveB ? value[i + 1] : 0;
    const c = haveC ? value[i + 2] : 0;
    out += BASE64[a >>> 2];
    out += BASE64[(a & 3) << 4 | b >>> 4];
    if (haveB) out += BASE64[(b & 15) << 2 | c >>> 6];
    else if (padding) out += "=";
    if (haveC) out += BASE64[c & 63];
    else if (padding) out += "=";
  }
  return out;
}
function decodeBase64(value, { padding = false } = {}) {
  if (typeof value !== "string") return null;
  if (padding) {
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) return null;
  } else if (!/^[A-Za-z0-9+/]*$/.test(value) || value.length % 4 === 1) return null;
  const stripped = padding ? value.replace(/=+$/, "") : value;
  const outputLength = Math.floor(stripped.length * 6 / 8);
  const out = new Uint8Array(outputLength);
  let accumulator = 0;
  let bits = 0;
  let offset = 0;
  for (let i = 0; i < stripped.length; i++) {
    const code = stripped.charCodeAt(i);
    if (code >= BASE64_VALUE.length || BASE64_VALUE[code] < 0) return null;
    accumulator = accumulator << 6 | BASE64_VALUE[code];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[offset++] = accumulator >>> bits & 255;
    }
  }
  if (bits > 0 && (accumulator & (1 << bits) - 1) !== 0) return null;
  if (encodeBase64(out, { padding }) !== value) return null;
  return out;
}

// src/bech32.js
var CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
var GENERATORS = [996825010, 642813549, 513874426, 1027748829, 705979059];
function polymod(values) {
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = (checksum & 33554431) << 5 ^ value;
    for (let i = 0; i < 5; i++) if (top >>> i & 1) checksum ^= GENERATORS[i];
  }
  return checksum >>> 0;
}
function expandHrp(hrp) {
  const out = [];
  for (const char of hrp) out.push(char.charCodeAt(0) >>> 5);
  out.push(0);
  for (const char of hrp) out.push(char.charCodeAt(0) & 31);
  return out;
}
function convertBits(data, from, to, pad) {
  let accumulator = 0;
  let bits = 0;
  const out = [];
  const maximum = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >>> from) return null;
    accumulator = accumulator << from | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push(accumulator >>> bits & maximum);
    }
  }
  if (pad && bits) out.push(accumulator << to - bits & maximum);
  else if (!pad && (bits >= from || accumulator << to - bits & maximum)) return null;
  return out;
}
function encodeBech32(hrp, data) {
  const words = convertBits(data, 8, 5, true);
  const values = [...expandHrp(hrp), ...words];
  const mod = polymod([...values, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push(mod >>> 5 * (5 - i) & 31);
  return hrp + "1" + [...words, ...checksum].map((word) => CHARSET[word]).join("");
}
function decodeBech32(value) {
  if (typeof value !== "string" || value !== value.toLowerCase() && value !== value.toUpperCase()) return null;
  const normalized = value.toLowerCase();
  const separator = normalized.lastIndexOf("1");
  if (separator < 1 || separator + 7 > normalized.length) return null;
  const hrp = normalized.slice(0, separator);
  const words = [];
  for (const char of normalized.slice(separator + 1)) {
    const word = CHARSET.indexOf(char);
    if (word === -1) return null;
    words.push(word);
  }
  if (polymod([...expandHrp(hrp), ...words]) !== 1) return null;
  const data = convertBits(words.slice(0, -6), 5, 8, false);
  return data === null ? null : { hrp, data: new Uint8Array(data) };
}

// src/age.js
var VERSION_LINE = "age-encryption.org/v1";
var AGE_X25519_INFO = utf8("age-encryption.org/v1/X25519");
var AGE_HEADER_INFO = utf8("header");
var ZERO_NONCE = new Uint8Array(12);
var random = (length) => (0, import_utils.randomBytes)(length);
function parseRecipient(recipient) {
  if (typeof recipient !== "string" || recipient !== recipient.toLowerCase()) fail("E_RECIPIENT", "recipient must be canonical lowercase age Bech32");
  const decoded = decodeBech32(recipient);
  if (!decoded || decoded.hrp !== "age" || decoded.data.length !== 32 || encodeBech32("age", decoded.data) !== recipient)
    fail("E_RECIPIENT", "invalid X25519 age recipient");
  return decoded.data;
}
function parseIdentity(identity) {
  if (typeof identity !== "string" || identity !== identity.toUpperCase() && identity !== identity.toLowerCase())
    fail("E_IDENTITY", "identity must use uniform Bech32 case");
  const decoded = decodeBech32(identity);
  if (!decoded || decoded.hrp !== "age-secret-key-" || decoded.data.length !== 32 || encodeBech32("age-secret-key-", decoded.data) !== identity.toLowerCase())
    fail("E_IDENTITY", "invalid X25519 age identity");
  return decoded.data;
}
function recipientFromIdentity(identity) {
  return encodeBech32("age", import_ed25519.x25519.getPublicKey(parseIdentity(identity)));
}
function formatRecipient(publicKey) {
  return encodeBech32("age", bytes(publicKey, 32, "publicKey"));
}
function formatIdentity(secretKey) {
  return encodeBech32("age-secret-key-", bytes(secretKey, 32, "secretKey")).toUpperCase();
}
function publicKeyFromSecretKey(secretKey) {
  return import_ed25519.x25519.getPublicKey(bytes(secretKey, 32, "secretKey"));
}
function createRecipientIdentity() {
  return createRecipientIdentityFromSecret(random(32));
}
function createRecipientIdentityFromSecret(secretKey) {
  const scalar = bytes(secretKey, 32, "secretKey");
  return { identity: formatIdentity(scalar), recipient: formatRecipient(publicKeyFromSecretKey(scalar)) };
}
function parseHeader(header) {
  bytes(header);
  let position = 0;
  const line = () => {
    const newline = header.indexOf(10, position);
    if (newline === -1) fail("E_AGE_HEADER_PARSE", "truncated age header");
    const value = new TextDecoder("utf-8", { fatal: true }).decode(header.subarray(position, newline));
    position = newline + 1;
    return value;
  };
  let version;
  try {
    version = line();
  } catch (error) {
    if (error?.code) throw error;
    fail("E_AGE_HEADER_PARSE", "age header is not valid UTF-8");
  }
  if (version !== VERSION_LINE) fail("E_AGE_HEADER_VERSION", "unsupported age header version");
  const stanzas = [];
  for (; ; ) {
    let current;
    try {
      current = line();
    } catch (error) {
      if (error?.code) throw error;
      fail("E_AGE_HEADER_PARSE", "age header is not valid UTF-8");
    }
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
    for (; ; ) {
      let bodyLine;
      try {
        bodyLine = line();
      } catch (error) {
        if (error?.code) throw error;
        fail("E_AGE_HEADER_PARSE", "age header is not valid UTF-8");
      }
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
  let text = `${VERSION_LINE}
`;
  for (const recipient of recipients) {
    const recipientPublic = typeof recipient === "string" ? parseRecipient(recipient) : bytes(recipient, 32, "recipient");
    const ephemeralSecret = rng(32);
    bytes(ephemeralSecret, 32, "random output");
    let shared;
    let wrapKey;
    try {
      const ephemeralPublic = import_ed25519.x25519.getPublicKey(ephemeralSecret);
      try {
        shared = import_ed25519.x25519.getSharedSecret(ephemeralSecret, recipientPublic);
      } catch {
        fail("E_RECIPIENT", "recipient is a low-order X25519 point");
      }
      if (allZero(shared)) fail("E_RECIPIENT", "recipient is a low-order X25519 point");
      wrapKey = (0, import_hkdf.hkdf)(import_sha256.sha256, shared, concat(ephemeralPublic, recipientPublic), AGE_X25519_INFO, 32);
      const wrapped = (0, import_chacha.chacha20poly1305)(wrapKey, ZERO_NONCE).encrypt(fileKey);
      text += `-> X25519 ${encodeBase64(ephemeralPublic)}
${encodeBase64(wrapped)}
`;
    } finally {
      ephemeralSecret.fill(0);
      shared?.fill(0);
      wrapKey?.fill(0);
    }
  }
  text += "---";
  const authenticated = utf8(text);
  const macKey = (0, import_hkdf.hkdf)(import_sha256.sha256, fileKey, EMPTY, AGE_HEADER_INFO, 32);
  try {
    const mac = (0, import_hmac.hmac)(import_sha256.sha256, macKey, authenticated);
    return utf8(`${text} ${encodeBase64(mac)}
`);
  } finally {
    macKey.fill(0);
  }
}
function decryptAgeHeader(header, identity) {
  const ownsScalar = typeof identity === "string";
  const scalar = ownsScalar ? parseIdentity(identity) : bytes(identity, 32, "identity");
  let fileKey = null;
  let authenticated = false;
  try {
    const parsed = parseHeader(header);
    if (parsed.stanzas.length === 0) fail("E_AGE_HEADER_PARSE", "age header has no recipients");
    const recipientPublic = import_ed25519.x25519.getPublicKey(scalar);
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
        try {
          shared = import_ed25519.x25519.getSharedSecret(scalar, ephemeralPublic);
        } catch {
          continue;
        }
        if (allZero(shared)) continue;
        wrapKey = (0, import_hkdf.hkdf)(import_sha256.sha256, shared, concat(ephemeralPublic, recipientPublic), AGE_X25519_INFO, 32);
        try {
          const candidate = (0, import_chacha.chacha20poly1305)(wrapKey, ZERO_NONCE).decrypt(stanza.body);
          if (candidate.length === 16) {
            fileKey = candidate;
            break;
          }
          candidate.fill(0);
        } catch {
        }
      } finally {
        shared?.fill(0);
        wrapKey?.fill(0);
      }
    }
    if (!fileKey) fail("E_WRONG_RECIPIENT", "identity does not match this file envelope");
    const macKey = (0, import_hkdf.hkdf)(import_sha256.sha256, fileKey, EMPTY, AGE_HEADER_INFO, 32);
    const expectedMac = (0, import_hmac.hmac)(import_sha256.sha256, macKey, parsed.authenticated);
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
var ageHeader = Object.freeze({
  seal: (fileKey, recipients) => encryptAgeHeader(fileKey, recipients, random),
  open: decryptAgeHeader
});
var ageInternals = Object.freeze({ encryptAgeHeader, decryptAgeHeader });

// src/file.js
var import_chacha2 = require("@noble/ciphers/chacha.js");
var import_hkdf2 = require("@noble/hashes/hkdf.js");
var import_sha2562 = require("@noble/hashes/sha256.js");
var import_utils2 = require("@noble/hashes/utils.js");
var MAGIC = utf8("PKFILE1\n");
var VERSION = 1;
var FILE_ID_BYTES = 16;
var NONCE_BYTES = 24;
var TAG_BYTES = 16;
var DEFAULT_CHUNK_SIZE = 1024 * 1024;
var MIN_CHUNK_SIZE = 64 * 1024;
var MAX_CHUNK_SIZE = 16 * 1024 * 1024;
var MAX_HEADER_SIZE = 1024 * 1024;
var MAX_AGE_HEADER_SIZE = 256 * 1024;
var MAX_METADATA_CIPHERTEXT_SIZE = 64 * 1024;
var METADATA_KEY_INFO = utf8("pksuite/file/metadata-key/v1");
var CHUNK_KEY_INFO = utf8("pksuite/file/chunk-key/v1");
var METADATA_AAD_DOMAIN = utf8("pksuite/file/metadata/v1");
var CHUNK_AAD_DOMAIN = utf8("pksuite/file/chunk/v1");
var DOMAIN_SEPARATOR = new Uint8Array([0]);
var encryptionStates = /* @__PURE__ */ new WeakMap();
var decryptionStates = /* @__PURE__ */ new WeakMap();
function validateGeometry(plaintextSize, chunkSize) {
  if (!Number.isSafeInteger(plaintextSize) || plaintextSize < 0) fail("E_INPUT", "plaintextSize must be a non-negative safe integer");
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE)
    fail("E_INPUT", `chunkSize must be between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE} bytes`);
  const chunkCount = Math.max(1, Math.ceil(plaintextSize / chunkSize));
  if (chunkCount > 4294967295) fail("E_INPUT", "file requires too many chunks");
  return chunkCount;
}
function expectedPlaintextLength({ plaintextSize, chunkSize, chunkCount }, index) {
  if (!Number.isInteger(index) || index < 0 || index >= chunkCount) fail("E_CHUNK_INDEX", "chunk index is outside the envelope");
  if (plaintextSize === 0) return 0;
  return index === chunkCount - 1 ? plaintextSize - chunkSize * index : chunkSize;
}
function canonicalJsonString(value, label) {
  let result = '"';
  for (let offset = 0; offset < value.length; ) {
    const first = value.charCodeAt(offset);
    let character;
    if (first >= 55296 && first <= 56319) {
      const second = value.charCodeAt(offset + 1);
      if (!(second >= 56320 && second <= 57343)) fail("E_METADATA", `${label} must contain only Unicode scalar values`);
      character = value.slice(offset, offset + 2);
      offset += 2;
    } else {
      if (first >= 56320 && first <= 57343) fail("E_METADATA", `${label} must contain only Unicode scalar values`);
      character = value[offset++];
    }
    if (character === '"') result += '\\"';
    else if (character === "\\") result += "\\\\";
    else if (first === 8) result += "\\b";
    else if (first === 9) result += "\\t";
    else if (first === 10) result += "\\n";
    else if (first === 12) result += "\\f";
    else if (first === 13) result += "\\r";
    else if (first < 32) result += `\\u${first.toString(16).padStart(4, "0")}`;
    else result += character;
  }
  return `${result}"`;
}
function canonicalMetadata(metadata) {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) fail("E_METADATA", "metadata must be an object");
  if (Object.keys(metadata).some((key) => !["name", "mediaType", "lastModified"].includes(key)))
    fail("E_METADATA", "metadata contains an unknown field");
  const { name, mediaType = "application/octet-stream", lastModified = null } = metadata;
  if (typeof name !== "string" || name.length === 0 || utf8(name).length > 4096 || /[\u0000-\u001f\u007f]/u.test(name))
    fail("E_METADATA", "metadata.name must be a non-empty filename without control characters");
  if (name === "." || name === ".." || /[\\/:]/u.test(name) || /[ .]$/u.test(name) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/iu.test(name))
    fail("E_METADATA", "metadata.name must be a portable single filename, not a path or device name");
  if (typeof mediaType !== "string" || utf8(mediaType).length > 255 || !/^[\x20-\x7e]*$/.test(mediaType))
    fail("E_METADATA", "metadata.mediaType must be printable ASCII no longer than 255 bytes");
  if (lastModified !== null && (!Number.isSafeInteger(lastModified) || lastModified < 0))
    fail("E_METADATA", "metadata.lastModified must be null or a non-negative safe integer");
  return utf8(`{"name":${canonicalJsonString(name, "metadata.name")},"mediaType":${canonicalJsonString(mediaType, "metadata.mediaType")},"lastModified":${lastModified === null ? "null" : String(lastModified)}}`);
}
function parseMetadata(plaintext) {
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  } catch {
    fail("E_METADATA", "encrypted metadata is not canonical UTF-8 JSON");
  }
  const canonical = canonicalMetadata(parsed);
  if (canonical.length !== plaintext.length || canonical.some((byte, index) => byte !== plaintext[index]))
    fail("E_METADATA", "encrypted metadata is not canonical");
  return parsed;
}
function structuralPrefix({ chunkSize, plaintextSize, chunkCount, fileId, ageHeader: ageHeader2 }) {
  return concat(u32(chunkSize), u64(plaintextSize), u32(chunkCount), fileId, u32(ageHeader2.length), ageHeader2);
}
function metadataAad(prefix) {
  return concat(METADATA_AAD_DOMAIN, DOMAIN_SEPARATOR, u32(VERSION), (0, import_sha2562.sha256)(concat(MAGIC, prefix)));
}
function chunkAad(record, index) {
  const expected = expectedPlaintextLength(record, index);
  return concat(
    CHUNK_AAD_DOMAIN,
    DOMAIN_SEPARATOR,
    u32(VERSION),
    record.fileId,
    record.headerCommitment,
    u32(index),
    u32(record.chunkCount),
    u64(record.plaintextSize),
    u32(record.chunkSize),
    u32(expected)
  );
}
function deriveMetadataKey(fileKey, fileId) {
  return (0, import_hkdf2.hkdf)(import_sha2562.sha256, fileKey, fileId, METADATA_KEY_INFO, 32);
}
function deriveChunkKey(fileKey, fileId, index) {
  return (0, import_hkdf2.hkdf)(import_sha2562.sha256, fileKey, concat(fileId, u32(index)), CHUNK_KEY_INFO, 32);
}
function parseEnvelopeHeader(header) {
  bytes(header);
  if (header.length < MAGIC.length + 4 || MAGIC.some((byte, index) => header[index] !== byte))
    fail("E_ENVELOPE_VERSION", "unsupported file envelope magic or version");
  let bodyLength;
  try {
    bodyLength = readU32(header, MAGIC.length);
  } catch {
    fail("E_ENVELOPE_PARSE", "truncated file envelope prelude");
  }
  if (bodyLength > MAX_HEADER_SIZE || bodyLength !== header.length - MAGIC.length - 4)
    fail("E_ENVELOPE_PARSE", "file envelope header length mismatch");
  let offset = MAGIC.length + 4;
  const take = (length, label) => {
    if (!Number.isInteger(length) || length < 0 || offset + length > header.length) fail("E_ENVELOPE_PARSE", `truncated ${label}`);
    const value = header.subarray(offset, offset + length);
    offset += length;
    return value;
  };
  let chunkSize, plaintextSize, chunkCount, ageHeaderLength, metadataLength;
  try {
    chunkSize = readU32(header, offset);
    offset += 4;
    plaintextSize = readU64(header, offset);
    offset += 8;
    chunkCount = readU32(header, offset);
    offset += 4;
  } catch {
    fail("E_ENVELOPE_PARSE", "invalid file geometry");
  }
  const fileId = take(FILE_ID_BYTES, "file id");
  try {
    ageHeaderLength = readU32(header, offset);
    offset += 4;
  } catch {
    fail("E_ENVELOPE_PARSE", "truncated age header length");
  }
  if (ageHeaderLength === 0 || ageHeaderLength > MAX_AGE_HEADER_SIZE) fail("E_ENVELOPE_PARSE", "invalid age header length");
  const ageHeader2 = take(ageHeaderLength, "age header");
  const prefixEnd = offset;
  const metadataNonce = take(NONCE_BYTES, "metadata nonce");
  try {
    metadataLength = readU32(header, offset);
    offset += 4;
  } catch {
    fail("E_ENVELOPE_PARSE", "truncated metadata length");
  }
  if (metadataLength < TAG_BYTES || metadataLength > MAX_METADATA_CIPHERTEXT_SIZE) fail("E_ENVELOPE_PARSE", "invalid metadata ciphertext length");
  const metadataCiphertext = take(metadataLength, "metadata ciphertext");
  if (offset !== header.length) fail("E_ENVELOPE_PARSE", "trailing bytes in file envelope header");
  const expectedCount = validateGeometry(plaintextSize, chunkSize);
  if (chunkCount !== expectedCount) fail("E_ENVELOPE_PARSE", "chunk count does not match file geometry");
  return {
    chunkSize,
    plaintextSize,
    chunkCount,
    fileId,
    ageHeader: ageHeader2,
    prefix: header.subarray(MAGIC.length + 4, prefixEnd),
    metadataNonce,
    metadataCiphertext,
    headerCommitment: (0, import_sha2562.sha256)(header)
  };
}
function makePublicState(kind, record, header, metadata) {
  return Object.freeze({
    kind,
    version: VERSION,
    header,
    metadata,
    plaintextSize: record.plaintextSize,
    chunkSize: record.chunkSize,
    chunkCount: record.chunkCount
  });
}
function createFileEncryptionImpl({ recipient, recipients, metadata, plaintextSize, chunkSize = DEFAULT_CHUNK_SIZE }, rng) {
  if (recipient !== void 0 && recipients !== void 0) fail("E_INPUT", "provide recipient or recipients, not both");
  const recipientList = recipients ?? (recipient === void 0 ? [] : [recipient]);
  const chunkCount = validateGeometry(plaintextSize, chunkSize);
  const fileKey = bytes(rng(16), 16, "random file key");
  let retained = false;
  try {
    const fileId = bytes(rng(FILE_ID_BYTES), FILE_ID_BYTES, "random file id");
    const ageHeader2 = ageInternals.encryptAgeHeader(fileKey, recipientList, rng);
    if (ageHeader2.length > MAX_AGE_HEADER_SIZE) fail("E_INPUT", "recipient header is too large");
    const prefix = structuralPrefix({ chunkSize, plaintextSize, chunkCount, fileId, ageHeader: ageHeader2 });
    const metadataNonce = bytes(rng(NONCE_BYTES), NONCE_BYTES, "random metadata nonce");
    const metadataPlaintext = canonicalMetadata(metadata);
    const metadataKey = deriveMetadataKey(fileKey, fileId);
    let metadataCiphertext;
    try {
      metadataCiphertext = (0, import_chacha2.xchacha20poly1305)(metadataKey, metadataNonce, metadataAad(prefix)).encrypt(metadataPlaintext);
    } finally {
      metadataKey.fill(0);
      metadataPlaintext.fill(0);
    }
    if (metadataCiphertext.length > MAX_METADATA_CIPHERTEXT_SIZE) fail("E_METADATA", "encrypted metadata is too large");
    const body = concat(prefix, metadataNonce, u32(metadataCiphertext.length), metadataCiphertext);
    if (body.length > MAX_HEADER_SIZE) fail("E_INPUT", "file envelope header is too large");
    const header = concat(MAGIC, u32(body.length), body);
    const record = {
      fileKey,
      fileId: new Uint8Array(fileId),
      plaintextSize,
      chunkSize,
      chunkCount,
      headerCommitment: (0, import_sha2562.sha256)(header),
      rng,
      seen: /* @__PURE__ */ new Set()
    };
    const state = makePublicState("encryption", record, header, void 0);
    encryptionStates.set(state, record);
    retained = true;
    return state;
  } finally {
    if (!retained) fileKey.fill(0);
  }
}
function createFileEncryption(options) {
  return createFileEncryptionImpl(options, import_utils2.randomBytes);
}
function extractFileEnvelopeAgeHeader(header) {
  const parsed = parseEnvelopeHeader(header);
  return new Uint8Array(parsed.ageHeader);
}
function encryptChunk({ state, index, plaintext }) {
  const record = encryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not a file-encryption state");
  bytes(plaintext);
  const expected = expectedPlaintextLength(record, index);
  if (plaintext.length !== expected) fail("E_CHUNK_SIZE", `chunk ${index} must contain exactly ${expected} plaintext bytes`);
  const nonce = bytes(record.rng(NONCE_BYTES), NONCE_BYTES, "random chunk nonce");
  const key = deriveChunkKey(record.fileKey, record.fileId, index);
  let ciphertext;
  try {
    ciphertext = (0, import_chacha2.xchacha20poly1305)(key, nonce, chunkAad(record, index)).encrypt(plaintext);
  } finally {
    key.fill(0);
  }
  record.seen.add(index);
  return concat(nonce, ciphertext);
}
function openFileEnvelope({ identity, unwrapFileKey, header }) {
  if (identity === void 0 === (unwrapFileKey === void 0))
    fail("E_INPUT", "provide exactly one of identity or unwrapFileKey");
  const parsed = parseEnvelopeHeader(header);
  const fileKey = identity !== void 0 ? ageInternals.decryptAgeHeader(parsed.ageHeader, identity) : new Uint8Array(bytes(unwrapFileKey(new Uint8Array(parsed.ageHeader)), 16, "unwrapped file key"));
  let retained = false;
  try {
    const metadataKey = deriveMetadataKey(fileKey, parsed.fileId);
    let metadataPlaintext;
    try {
      metadataPlaintext = (0, import_chacha2.xchacha20poly1305)(metadataKey, parsed.metadataNonce, metadataAad(parsed.prefix)).decrypt(parsed.metadataCiphertext);
    } catch {
      fail("E_ENVELOPE_AUTH", "file metadata authentication failed");
    } finally {
      metadataKey.fill(0);
    }
    let metadata;
    try {
      metadata = parseMetadata(metadataPlaintext);
    } finally {
      metadataPlaintext.fill(0);
    }
    const record = {
      fileKey,
      fileId: new Uint8Array(parsed.fileId),
      plaintextSize: parsed.plaintextSize,
      chunkSize: parsed.chunkSize,
      chunkCount: parsed.chunkCount,
      headerCommitment: new Uint8Array(parsed.headerCommitment),
      seen: /* @__PURE__ */ new Set()
    };
    const state = makePublicState("decryption", record, new Uint8Array(header), metadata);
    decryptionStates.set(state, record);
    retained = true;
    return state;
  } finally {
    if (!retained) fileKey.fill(0);
  }
}
function decryptChunk({ state, index, ciphertext }) {
  const record = decryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not a file-decryption state");
  bytes(ciphertext);
  const expected = expectedPlaintextLength(record, index);
  if (ciphertext.length !== NONCE_BYTES + expected + TAG_BYTES)
    fail("E_CHUNK_SIZE", `chunk ${index} ciphertext has the wrong length`);
  const nonce = ciphertext.subarray(0, NONCE_BYTES);
  const body = ciphertext.subarray(NONCE_BYTES);
  const key = deriveChunkKey(record.fileKey, record.fileId, index);
  let plaintext;
  try {
    plaintext = (0, import_chacha2.xchacha20poly1305)(key, nonce, chunkAad(record, index)).decrypt(body);
  } catch {
    fail("E_CHUNK_AUTH", `chunk ${index} authentication failed`);
  } finally {
    key.fill(0);
  }
  record.seen.add(index);
  return plaintext;
}
function finalizeEnvelope(state) {
  const record = encryptionStates.get(state) ?? decryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not a file-envelope state");
  if (record.seen.size !== record.chunkCount) fail("E_ENVELOPE_INCOMPLETE", `expected ${record.chunkCount} authenticated chunks, observed ${record.seen.size}`);
  const finalized = Object.freeze({
    version: VERSION,
    header: state.header,
    metadata: state.metadata,
    plaintextSize: record.plaintextSize,
    chunkSize: record.chunkSize,
    chunkCount: record.chunkCount
  });
  disposeEnvelope(state);
  return finalized;
}
function disposeEnvelope(state) {
  const record = encryptionStates.get(state) ?? decryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not an active file-envelope state");
  record.fileKey.fill(0);
  record.seen.clear();
  encryptionStates.delete(state);
  decryptionStates.delete(state);
}
var fileInternals = Object.freeze({
  createFileEncryptionWithRandom: createFileEncryptionImpl,
  parseEnvelopeHeader,
  metadataAad,
  chunkAad,
  constants: Object.freeze({ MAGIC, VERSION, NONCE_BYTES, TAG_BYTES, DEFAULT_CHUNK_SIZE, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE })
});

// src/identity.js
var import_aes = require("@noble/ciphers/aes.js");
var import_hkdf3 = require("@noble/hashes/hkdf.js");
var import_sha2563 = require("@noble/hashes/sha256.js");
var LABEL = /^[a-z0-9-]{1,32}$/;
var RP_ID = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
var KEK_INFO = utf8("pkvault/kek/prf/v1");
var AAD_PREFIX = utf8("pkvault/identity/v1");
var ZERO = Uint8Array.of(0);
function identityFailure(message) {
  fail("E_IDENTITY_PARSE", message);
}
function base64(value, name) {
  const decoded = decodeBase64(value, { padding: true });
  if (decoded === null) identityFailure(`non-canonical base64 in ${name}`);
  return decoded;
}
function parseWrappedIdentity(blob) {
  bytes(blob, void 0, "blob");
  if (blob.includes(13)) identityFailure("CR byte present");
  if (blob.length === 0 || blob[blob.length - 1] !== 10) identityFailure("missing final LF");
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(blob);
  } catch {
    identityFailure("not valid UTF-8");
  }
  const lines = text.split("\n");
  lines.pop();
  const version = /^#! pkvault-identity ([0-9]+)$/u.exec(lines[0] ?? "");
  if (version === null || !/^[1-9][0-9]*$/u.test(version[1])) identityFailure("first line is not an identity version line");
  if (version[1] !== "1") fail("E_IDENTITY_VERSION", `upgrade required: blob is pkvault-identity ${version[1]}`);
  const label = (lines[1] ?? "").startsWith("#! label: ") ? lines[1].slice(10) : "";
  const recipient = (lines[2] ?? "").startsWith("#! recipient: ") ? lines[2].slice(14) : "";
  if (!LABEL.test(label)) identityFailure("bad or missing label");
  let publicKey;
  try {
    publicKey = parseRecipient(recipient);
  } catch {
    identityFailure("bad or missing recipient");
  }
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
  if (usable === 0) fail("E_IDENTITY_NO_WRAP", "no usable wraps (all are newer versions \u2014 upgrade required)");
  return { version: 1, label, recipient, publicKey, wraps };
}
function unwrapWrappedIdentityWithPrf({ blob, credentialId, prfOutput }) {
  bytes(credentialId, void 0, "credentialId");
  bytes(prfOutput, 32, "prfOutput");
  const parsed = parseWrappedIdentity(blob);
  const wrap = parsed.wraps.find((candidate) => candidate.type === "prf" && equal(candidate.credentialId, credentialId));
  if (wrap === void 0) fail("E_IDENTITY_NO_WRAP", "no prf wrap for that credential");
  const kek = (0, import_hkdf3.hkdf)(import_sha2563.sha256, prfOutput, parsed.publicKey, KEK_INFO, 32);
  let secretKey;
  try {
    try {
      secretKey = (0, import_aes.gcm)(kek, wrap.nonce, concat(AAD_PREFIX, ZERO, parsed.publicKey, utf8("prf"))).decrypt(wrap.ciphertext);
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
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  PkCryptoError,
  ageHeader,
  createFileEncryption,
  createRecipientIdentity,
  createRecipientIdentityFromSecret,
  decryptChunk,
  disposeEnvelope,
  encryptChunk,
  extractFileEnvelopeAgeHeader,
  finalizeEnvelope,
  formatIdentity,
  formatRecipient,
  openFileEnvelope,
  parseIdentity,
  parseRecipient,
  parseWrappedIdentity,
  publicKeyFromSecretKey,
  recipientFromIdentity,
  unwrapWrappedIdentityWithPrf
});
//# sourceMappingURL=index.cjs.map
