import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRecipientIdentityFromSecret } from "../src/age.js";
import { encryptChunk, fileInternals, finalizeEnvelope } from "../src/file.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const sequence = (start, length) => Uint8Array.from({ length }, (_, index) => (start + index) & 0xff);
const hex = (value) => Buffer.from(value).toString("hex");
const b64 = (value) => Buffer.from(value).toString("base64");
const digest = (value) => createHash("sha256").update(value).digest("hex");

const secretKey = sequence(0xa0, 32);
const identity = createRecipientIdentityFromSecret(secretKey);
const wrongIdentity = createRecipientIdentityFromSecret(sequence(0xc0, 32));
const randomValues = [
  sequence(0x00, 16), // file key
  sequence(0x10, 16), // file id
  sequence(0x20, 32), // age ephemeral secret
  sequence(0x40, 24), // metadata nonce
  sequence(0x60, 24), // chunk 0 nonce
  sequence(0x80, 24), // chunk 1 nonce
];
const rng = (length) => {
  const next = randomValues.shift();
  if (!next || next.length !== length) throw new Error(`deterministic RNG expected ${next?.length ?? "no more"} bytes, requested ${length}`);
  return next;
};

const chunkSize = 64 * 1024;
const plaintext0 = Uint8Array.from({ length: chunkSize }, (_, index) => index & 0xff);
const plaintext1 = new Uint8Array([0xfa, 0xce, 0x01]);
const state = fileInternals.createFileEncryptionWithRandom({
  recipient: identity.recipient,
  plaintextSize: plaintext0.length + plaintext1.length,
  chunkSize,
  metadata: { name: "Smith 2025 W-2.pdf", mediaType: "application/pdf", lastModified: 1784313600000 },
}, rng);
const ciphertext0 = encryptChunk({ state, index: 0, plaintext: plaintext0 });
const ciphertext1 = encryptChunk({ state, index: 1, plaintext: plaintext1 });
finalizeEnvelope(state);
if (randomValues.length !== 0) throw new Error("deterministic RNG values were not fully consumed");
const parsed = fileInternals.parseEnvelopeHeader(state.header);
const metadataAssociatedData = fileInternals.metadataAad(parsed.prefix);

const vector = {
  note: "PKFILE1 v1 known-answer vector. Fixed keys and nonces are test data only and MUST NOT be reused.",
  identity: {
    secret_key: hex(secretKey),
    identity: identity.identity,
    recipient: identity.recipient,
  },
  file: {
    plaintext_size: state.plaintextSize,
    chunk_size: state.chunkSize,
    chunk_count: state.chunkCount,
    metadata: {
      name: "Smith 2025 W-2.pdf",
      mediaType: "application/pdf",
      lastModified: 1784313600000,
    },
    file_id_hex: hex(parsed.fileId),
    age_header_base64: b64(parsed.ageHeader),
    metadata_nonce_hex: hex(parsed.metadataNonce),
    metadata_ciphertext_base64: b64(parsed.metadataCiphertext),
    metadata_aad_hex: hex(metadataAssociatedData),
    header_base64: b64(state.header),
    header_sha256: digest(state.header),
  },
  chunks: [
    {
      index: 0,
      plaintext_pattern: "byte[index mod 256] repeated to chunk_size",
      plaintext_sha256: digest(plaintext0),
      nonce_hex: hex(ciphertext0.subarray(0, 24)),
      aad_hex: hex(fileInternals.chunkAad(parsed, 0)),
      ciphertext_base64: b64(ciphertext0),
      ciphertext_sha256: digest(ciphertext0),
    },
    {
      index: 1,
      plaintext_hex: hex(plaintext1),
      plaintext_sha256: digest(plaintext1),
      nonce_hex: hex(ciphertext1.subarray(0, 24)),
      aad_hex: hex(fileInternals.chunkAad(parsed, 1)),
      ciphertext_base64: b64(ciphertext1),
      ciphertext_sha256: digest(ciphertext1),
    },
  ],
};

mkdirSync(join(root, "vectors"), { recursive: true });
writeFileSync(join(root, "vectors/file-v1.json"), JSON.stringify(vector, null, 2) + "\n");
const tampering = {
  note: "Executable mutation cases for file-v1.json. packages/crypto/test/file.test.js MUST execute every listed case.",
  base_vector: "file-v1.json",
  wrong_identity: wrongIdentity.identity,
  cases: [
    { id: "wrong-recipient", operation: "open_wrong_identity", expected_code: "E_WRONG_RECIPIENT" },
    { id: "metadata-tamper", operation: "xor_header_byte", offset_from_end: 1, xor: 1, expected_code: "E_ENVELOPE_AUTH" },
    { id: "chunk-tamper", operation: "xor_chunk_byte", chunk: 0, offset_from_end: 1, xor: 1, expected_code: "E_CHUNK_AUTH" },
    { id: "chunk-truncation", operation: "truncate_chunk", chunk: 0, bytes: 1, expected_code: "E_CHUNK_SIZE" },
    { id: "chunk-extension", operation: "extend_chunk", chunk: 0, hex: "00", expected_code: "E_CHUNK_SIZE" },
    { id: "chunk-reordering", operation: "present_chunk_at_index", chunk: 0, index: 1, expected_code: "E_CHUNK_SIZE" },
    { id: "file-truncation", operation: "omit_chunk_then_finalize", omit: 1, expected_code: "E_ENVELOPE_INCOMPLETE" },
    { id: "cross-file-substitution", operation: "substitute_same_geometry_file", chunk: 0, expected_code: "E_CHUNK_AUTH" },
    { id: "retry-nonce-reuse", operation: "assert_retry_nonce_distinct", chunk: 0 },
  ],
};
writeFileSync(join(root, "vectors/file-v1-tampering.json"), JSON.stringify(tampering, null, 2) + "\n");
console.log(`wrote vectors/file-v1.json (${state.header.length} header bytes, ${ciphertext0.length + ciphertext1.length} ciphertext bytes)`);
