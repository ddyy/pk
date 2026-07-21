import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha256.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { ageInternals } from "./age.js";
import { bytes, concat, readU32, readU64, u32, u64, utf8 } from "./bytes.js";
import { fail } from "./error.js";

const MAGIC = utf8("PKFILE1\n");
const VERSION = 1;
const FILE_ID_BYTES = 16;
const NONCE_BYTES = 24;
const TAG_BYTES = 16;
const DEFAULT_CHUNK_SIZE = 1024 * 1024;
const MIN_CHUNK_SIZE = 64 * 1024;
const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
const MAX_HEADER_SIZE = 1024 * 1024;
const MAX_AGE_HEADER_SIZE = 256 * 1024;
const MAX_METADATA_CIPHERTEXT_SIZE = 64 * 1024;

const METADATA_KEY_INFO = utf8("pksuite/file/metadata-key/v1");
const CHUNK_KEY_INFO = utf8("pksuite/file/chunk-key/v1");
const METADATA_AAD_DOMAIN = utf8("pksuite/file/metadata/v1");
const CHUNK_AAD_DOMAIN = utf8("pksuite/file/chunk/v1");
const DOMAIN_SEPARATOR = new Uint8Array([0]);

const encryptionStates = new WeakMap();
const decryptionStates = new WeakMap();

function validateGeometry(plaintextSize, chunkSize) {
  if (!Number.isSafeInteger(plaintextSize) || plaintextSize < 0) fail("E_INPUT", "plaintextSize must be a non-negative safe integer");
  if (!Number.isInteger(chunkSize) || chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE)
    fail("E_INPUT", `chunkSize must be between ${MIN_CHUNK_SIZE} and ${MAX_CHUNK_SIZE} bytes`);
  const chunkCount = Math.max(1, Math.ceil(plaintextSize / chunkSize));
  if (chunkCount > 0xffffffff) fail("E_INPUT", "file requires too many chunks");
  return chunkCount;
}

function expectedPlaintextLength({ plaintextSize, chunkSize, chunkCount }, index) {
  if (!Number.isInteger(index) || index < 0 || index >= chunkCount) fail("E_CHUNK_INDEX", "chunk index is outside the envelope");
  if (plaintextSize === 0) return 0;
  return index === chunkCount - 1 ? plaintextSize - chunkSize * index : chunkSize;
}

function canonicalJsonString(value, label) {
  let result = '"';
  for (let offset = 0; offset < value.length;) {
    const first = value.charCodeAt(offset);
    let character;
    if (first >= 0xd800 && first <= 0xdbff) {
      const second = value.charCodeAt(offset + 1);
      if (!(second >= 0xdc00 && second <= 0xdfff)) fail("E_METADATA", `${label} must contain only Unicode scalar values`);
      character = value.slice(offset, offset + 2);
      offset += 2;
    } else {
      if (first >= 0xdc00 && first <= 0xdfff) fail("E_METADATA", `${label} must contain only Unicode scalar values`);
      character = value[offset++];
    }
    if (character === '"') result += '\\"';
    else if (character === "\\") result += "\\\\";
    else if (first === 0x08) result += "\\b";
    else if (first === 0x09) result += "\\t";
    else if (first === 0x0a) result += "\\n";
    else if (first === 0x0c) result += "\\f";
    else if (first === 0x0d) result += "\\r";
    else if (first < 0x20) result += `\\u${first.toString(16).padStart(4, "0")}`;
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
  try { parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)); }
  catch { fail("E_METADATA", "encrypted metadata is not canonical UTF-8 JSON"); }
  const canonical = canonicalMetadata(parsed);
  if (canonical.length !== plaintext.length || canonical.some((byte, index) => byte !== plaintext[index]))
    fail("E_METADATA", "encrypted metadata is not canonical");
  return parsed;
}

function structuralPrefix({ chunkSize, plaintextSize, chunkCount, fileId, ageHeader }) {
  return concat(u32(chunkSize), u64(plaintextSize), u32(chunkCount), fileId, u32(ageHeader.length), ageHeader);
}

function metadataAad(prefix) {
  return concat(METADATA_AAD_DOMAIN, DOMAIN_SEPARATOR, u32(VERSION), sha256(concat(MAGIC, prefix)));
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
    u32(expected),
  );
}

function deriveMetadataKey(fileKey, fileId) {
  return hkdf(sha256, fileKey, fileId, METADATA_KEY_INFO, 32);
}

function deriveChunkKey(fileKey, fileId, index) {
  return hkdf(sha256, fileKey, concat(fileId, u32(index)), CHUNK_KEY_INFO, 32);
}

function parseEnvelopeHeader(header) {
  bytes(header);
  if (header.length < MAGIC.length + 4 || MAGIC.some((byte, index) => header[index] !== byte))
    fail("E_ENVELOPE_VERSION", "unsupported file envelope magic or version");
  let bodyLength;
  try { bodyLength = readU32(header, MAGIC.length); }
  catch { fail("E_ENVELOPE_PARSE", "truncated file envelope prelude"); }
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
    chunkSize = readU32(header, offset); offset += 4;
    plaintextSize = readU64(header, offset); offset += 8;
    chunkCount = readU32(header, offset); offset += 4;
  } catch { fail("E_ENVELOPE_PARSE", "invalid file geometry"); }
  const fileId = take(FILE_ID_BYTES, "file id");
  try { ageHeaderLength = readU32(header, offset); offset += 4; }
  catch { fail("E_ENVELOPE_PARSE", "truncated age header length"); }
  if (ageHeaderLength === 0 || ageHeaderLength > MAX_AGE_HEADER_SIZE) fail("E_ENVELOPE_PARSE", "invalid age header length");
  const ageHeader = take(ageHeaderLength, "age header");
  const prefixEnd = offset;
  const metadataNonce = take(NONCE_BYTES, "metadata nonce");
  try { metadataLength = readU32(header, offset); offset += 4; }
  catch { fail("E_ENVELOPE_PARSE", "truncated metadata length"); }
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
    ageHeader,
    prefix: header.subarray(MAGIC.length + 4, prefixEnd),
    metadataNonce,
    metadataCiphertext,
    headerCommitment: sha256(header),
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
    chunkCount: record.chunkCount,
  });
}

function createFileEncryptionImpl({ recipient, recipients, metadata, plaintextSize, chunkSize = DEFAULT_CHUNK_SIZE }, rng) {
  if (recipient !== undefined && recipients !== undefined) fail("E_INPUT", "provide recipient or recipients, not both");
  const recipientList = recipients ?? (recipient === undefined ? [] : [recipient]);
  const chunkCount = validateGeometry(plaintextSize, chunkSize);
  const fileKey = bytes(rng(16), 16, "random file key");
  let retained = false;
  try {
    const fileId = bytes(rng(FILE_ID_BYTES), FILE_ID_BYTES, "random file id");
    const ageHeader = ageInternals.encryptAgeHeader(fileKey, recipientList, rng);
    if (ageHeader.length > MAX_AGE_HEADER_SIZE) fail("E_INPUT", "recipient header is too large");
    const prefix = structuralPrefix({ chunkSize, plaintextSize, chunkCount, fileId, ageHeader });
    const metadataNonce = bytes(rng(NONCE_BYTES), NONCE_BYTES, "random metadata nonce");
    const metadataPlaintext = canonicalMetadata(metadata);
    const metadataKey = deriveMetadataKey(fileKey, fileId);
    let metadataCiphertext;
    try { metadataCiphertext = xchacha20poly1305(metadataKey, metadataNonce, metadataAad(prefix)).encrypt(metadataPlaintext); }
    finally { metadataKey.fill(0); metadataPlaintext.fill(0); }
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
      headerCommitment: sha256(header),
      rng,
      seen: new Set(),
    };
    const state = makePublicState("encryption", record, header, undefined);
    encryptionStates.set(state, record);
    retained = true;
    return state;
  } finally {
    if (!retained) fileKey.fill(0);
  }
}

export function createFileEncryption(options) {
  return createFileEncryptionImpl(options, randomBytes);
}

export function extractFileEnvelopeAgeHeader(header) {
  const parsed = parseEnvelopeHeader(header);
  return new Uint8Array(parsed.ageHeader);
}

export function encryptChunk({ state, index, plaintext }) {
  const record = encryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not a file-encryption state");
  bytes(plaintext);
  const expected = expectedPlaintextLength(record, index);
  if (plaintext.length !== expected) fail("E_CHUNK_SIZE", `chunk ${index} must contain exactly ${expected} plaintext bytes`);
  const nonce = bytes(record.rng(NONCE_BYTES), NONCE_BYTES, "random chunk nonce");
  const key = deriveChunkKey(record.fileKey, record.fileId, index);
  let ciphertext;
  try { ciphertext = xchacha20poly1305(key, nonce, chunkAad(record, index)).encrypt(plaintext); }
  finally { key.fill(0); }
  record.seen.add(index);
  return concat(nonce, ciphertext);
}

export function openFileEnvelope({ identity, unwrapFileKey, header }) {
  if ((identity === undefined) === (unwrapFileKey === undefined))
    fail("E_INPUT", "provide exactly one of identity or unwrapFileKey");
  const parsed = parseEnvelopeHeader(header);
  // unwrapFileKey supports holders that never release an identity scalar
  // (e.g. the pkvault agent): it receives a COPY of the age header and must
  // return the 16-byte file key. The package copies the result, so the
  // caller may wipe its own buffer afterwards.
  const fileKey = identity !== undefined
    ? ageInternals.decryptAgeHeader(parsed.ageHeader, identity)
    : new Uint8Array(bytes(unwrapFileKey(new Uint8Array(parsed.ageHeader)), 16, "unwrapped file key"));
  let retained = false;
  try {
    const metadataKey = deriveMetadataKey(fileKey, parsed.fileId);
    let metadataPlaintext;
    try { metadataPlaintext = xchacha20poly1305(metadataKey, parsed.metadataNonce, metadataAad(parsed.prefix)).decrypt(parsed.metadataCiphertext); }
    catch { fail("E_ENVELOPE_AUTH", "file metadata authentication failed"); }
    finally { metadataKey.fill(0); }
    let metadata;
    try { metadata = parseMetadata(metadataPlaintext); }
    finally { metadataPlaintext.fill(0); }
    const record = {
      fileKey,
      fileId: new Uint8Array(parsed.fileId),
      plaintextSize: parsed.plaintextSize,
      chunkSize: parsed.chunkSize,
      chunkCount: parsed.chunkCount,
      headerCommitment: new Uint8Array(parsed.headerCommitment),
      seen: new Set(),
    };
    const state = makePublicState("decryption", record, new Uint8Array(header), metadata);
    decryptionStates.set(state, record);
    retained = true;
    return state;
  } finally {
    if (!retained) fileKey.fill(0);
  }
}

export function decryptChunk({ state, index, ciphertext }) {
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
  try { plaintext = xchacha20poly1305(key, nonce, chunkAad(record, index)).decrypt(body); }
  catch { fail("E_CHUNK_AUTH", `chunk ${index} authentication failed`); }
  finally { key.fill(0); }
  record.seen.add(index);
  return plaintext;
}

export function finalizeEnvelope(state) {
  const record = encryptionStates.get(state) ?? decryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not a file-envelope state");
  if (record.seen.size !== record.chunkCount) fail("E_ENVELOPE_INCOMPLETE", `expected ${record.chunkCount} authenticated chunks, observed ${record.seen.size}`);
  const finalized = Object.freeze({
    version: VERSION,
    header: state.header,
    metadata: state.metadata,
    plaintextSize: record.plaintextSize,
    chunkSize: record.chunkSize,
    chunkCount: record.chunkCount,
  });
  disposeEnvelope(state);
  return finalized;
}

export function disposeEnvelope(state) {
  const record = encryptionStates.get(state) ?? decryptionStates.get(state);
  if (!record) fail("E_STATE", "state is not an active file-envelope state");
  record.fileKey.fill(0);
  record.seen.clear();
  encryptionStates.delete(state);
  decryptionStates.delete(state);
}

export const fileInternals = Object.freeze({
  createFileEncryptionWithRandom: createFileEncryptionImpl,
  parseEnvelopeHeader,
  metadataAad,
  chunkAad,
  constants: Object.freeze({ MAGIC, VERSION, NONCE_BYTES, TAG_BYTES, DEFAULT_CHUNK_SIZE, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE }),
});
