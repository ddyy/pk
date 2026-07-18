// Deliberately independent PKFILE1 reader used only for conformance tests.
// It does not import @pksuite/crypto source or bundles. Node's crypto handles
// age/X25519, HKDF, HMAC, SHA-256, and ChaCha20-Poly1305; noble supplies only
// the XChaCha20-Poly1305 primitive absent from node:crypto.
import {
  createDecipheriv,
  createHmac,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  hkdfSync,
  timingSafeEqual,
  createHash,
} from "node:crypto";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";

const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const MAGIC = Buffer.from("PKFILE1\n");
const u32 = (value) => { const out = Buffer.alloc(4); out.writeUInt32BE(value); return out; };
const u64 = (value) => { const out = Buffer.alloc(8); out.writeBigUInt64BE(BigInt(value)); return out; };
const sha256 = (value) => createHash("sha256").update(value).digest();
const hkdf = (ikm, salt, info, length = 32) => Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from(info), length));

function privateKey(raw) {
  return createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: "der", type: "pkcs8" });
}

function publicKey(raw) {
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: "der", type: "spki" });
}

function publicFromPrivate(raw) {
  return createPublicKey(privateKey(raw)).export({ format: "der", type: "spki" }).subarray(-32);
}

function chachaOpen(key, ciphertext) {
  const decipher = createDecipheriv("chacha20-poly1305", key, Buffer.alloc(12), { authTagLength: 16 });
  decipher.setAuthTag(ciphertext.subarray(-16));
  return Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
}

function openAgeHeader(header, secret) {
  const text = Buffer.from(header).toString("utf8");
  const lines = text.split("\n");
  if (lines.shift() !== "age-encryption.org/v1") throw new Error("reference: bad age version");
  const recipientPublic = publicFromPrivate(secret);
  let fileKey;
  let marker;
  for (let index = 0; index < lines.length;) {
    const line = lines[index++];
    if (line.startsWith("--- ")) { marker = line; break; }
    const match = /^-> X25519 ([A-Za-z0-9+/]+)$/.exec(line);
    if (!match) throw new Error("reference: unsupported age stanza");
    const ephemeral = Buffer.from(match[1], "base64");
    const body = Buffer.from(lines[index++], "base64");
    const shared = diffieHellman({ privateKey: privateKey(secret), publicKey: publicKey(ephemeral) });
    const wrapKey = hkdf(shared, Buffer.concat([ephemeral, recipientPublic]), "age-encryption.org/v1/X25519");
    try { fileKey ??= chachaOpen(wrapKey, body); }
    catch { /* stanza belongs to another recipient */ }
    finally { shared.fill(0); wrapKey.fill(0); }
  }
  if (!fileKey || !marker) throw new Error("reference: no matching age stanza");
  const markerOffset = text.lastIndexOf("--- ");
  const authenticated = Buffer.from(`${text.slice(0, markerOffset)}---`);
  const macKey = hkdf(fileKey, Buffer.alloc(0), "header");
  const expected = createHmac("sha256", macKey).update(authenticated).digest();
  const actual = Buffer.from(marker.slice(4), "base64");
  macKey.fill(0);
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) throw new Error("reference: bad age MAC");
  expected.fill(0);
  return fileKey;
}

export function readVectorWithIndependentNodeImplementation(vector) {
  const header = Buffer.from(vector.file.header_base64, "base64");
  if (!header.subarray(0, 8).equals(MAGIC)) throw new Error("reference: bad PKFILE1 magic");
  if (header.readUInt32BE(8) !== header.length - 12) throw new Error("reference: bad header length");
  let offset = 12;
  const chunkSize = header.readUInt32BE(offset); offset += 4;
  const plaintextSize = Number(header.readBigUInt64BE(offset)); offset += 8;
  const chunkCount = header.readUInt32BE(offset); offset += 4;
  const fileId = header.subarray(offset, offset + 16); offset += 16;
  const ageLength = header.readUInt32BE(offset); offset += 4;
  const ageHeader = header.subarray(offset, offset + ageLength); offset += ageLength;
  const structuralPrefix = header.subarray(12, offset);
  const metadataNonce = header.subarray(offset, offset + 24); offset += 24;
  const metadataLength = header.readUInt32BE(offset); offset += 4;
  const metadataCiphertext = header.subarray(offset, offset + metadataLength); offset += metadataLength;
  if (offset !== header.length) throw new Error("reference: trailing header data");

  const fileKey = openAgeHeader(ageHeader, Buffer.from(vector.identity.secret_key, "hex"));
  try {
    const metadataKey = hkdf(fileKey, fileId, "pksuite/file/metadata-key/v1");
    const metadataAad = Buffer.concat([
      Buffer.from("pksuite/file/metadata/v1\0"),
      u32(1),
      sha256(Buffer.concat([MAGIC, structuralPrefix])),
    ]);
    let metadataPlaintext;
    try { metadataPlaintext = xchacha20poly1305(metadataKey, metadataNonce, metadataAad).decrypt(metadataCiphertext); }
    finally { metadataKey.fill(0); }
    const metadataText = new TextDecoder("utf-8", { fatal: true }).decode(metadataPlaintext);
    metadataPlaintext.fill(0);
    const metadata = JSON.parse(metadataText);

    const plaintextDigests = [];
    for (const entry of vector.chunks) {
      const expectedLength = entry.index === chunkCount - 1 ? plaintextSize - chunkSize * entry.index : chunkSize;
      const chunkAad = Buffer.concat([
        Buffer.from("pksuite/file/chunk/v1\0"),
        u32(1), fileId, sha256(header), u32(entry.index), u32(chunkCount),
        u64(plaintextSize), u32(chunkSize), u32(expectedLength),
      ]);
      const chunkKey = hkdf(fileKey, Buffer.concat([fileId, u32(entry.index)]), "pksuite/file/chunk-key/v1");
      const stored = Buffer.from(entry.ciphertext_base64, "base64");
      let plaintext;
      try { plaintext = xchacha20poly1305(chunkKey, stored.subarray(0, 24), chunkAad).decrypt(stored.subarray(24)); }
      finally { chunkKey.fill(0); }
      plaintextDigests.push(sha256(plaintext).toString("hex"));
      plaintext.fill(0);
    }
    return { metadata, chunkSize, plaintextSize, chunkCount, plaintextDigests };
  } finally { fileKey.fill(0); }
}
