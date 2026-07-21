import test from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync } from "node:crypto";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import {
  createFileEncryption,
  createRecipientIdentity,
  createRecipientIdentityFromSecret,
  decryptChunk,
  disposeEnvelope,
  encryptChunk,
  extractFileEnvelopeAgeHeader,
  finalizeEnvelope,
  openFileEnvelope,
  ageHeader,
  parseIdentity,
  parseRecipient,
  recipientFromIdentity,
} from "../dist/index.js";
import { ageInternals } from "../src/age.js";
import {
  disposeEnvelope as disposeSourceEnvelope,
  encryptChunk as encryptSourceChunk,
  fileInternals,
  finalizeEnvelope as finalizeSourceEnvelope,
} from "../src/file.js";

const require = createRequire(import.meta.url);
const cjs = require("../dist/index.cjs");
const pkvaultAge = require("../../../apps/pkvault/src/age.js");
const vector = JSON.parse(readFileSync(new URL("../vectors/file-v1.json", import.meta.url), "utf8"));
const tamperingVector = JSON.parse(readFileSync(new URL("../vectors/file-v1-tampering.json", import.meta.url), "utf8"));
const externalAge = JSON.parse(readFileSync(new URL("../vectors/age-cli-v1.json", import.meta.url), "utf8"));
const externalAgeBytes = readFileSync(new URL("../vectors/age-cli-v1.age", import.meta.url));
const b64 = (value) => new Uint8Array(Buffer.from(value, "base64"));
const hex = (value) => Buffer.from(value, "hex");
const sha = (value) => createHash("sha256").update(value).digest("hex");
const throwsCode = (fn, code) => assert.throws(fn, (error) => {
  assert.equal(error.code, code, error.message);
  return true;
});

test("published artifacts execute declared noble dependencies instead of vendoring them", () => {
  const esm = readFileSync(new URL("../dist/index.js", import.meta.url), "utf8");
  const commonjs = readFileSync(new URL("../dist/index.cjs", import.meta.url), "utf8");
  assert.match(esm, /from "@noble\/ciphers\/chacha\.js"/);
  assert.match(commonjs, /require\("@noble\/ciphers\/chacha\.js"\)/);
  for (const name of ["index.js.map", "index.cjs.map"]) {
    const map = JSON.parse(readFileSync(new URL(`../dist/${name}`, import.meta.url), "utf8"));
    assert.equal(map.sources.some((source) => source.includes("node_modules/@noble") || source.includes("node_modules/.pnpm/@noble")), false);
  }
});

function chunksFor(state, fill = (index, length) => new Uint8Array(length).fill(index + 1)) {
  const chunks = [];
  for (let index = 0; index < state.chunkCount; index++) {
    const remaining = state.plaintextSize - index * state.chunkSize;
    const length = state.plaintextSize === 0 ? 0 : Math.min(state.chunkSize, remaining);
    chunks.push(fill(index, length));
  }
  return chunks;
}

test("canonical age identity handling is shared with pkvault", () => {
  const secret = createHash("sha256").update("shared-age-identity").digest();
  const shared = createRecipientIdentityFromSecret(secret);
  const legacy = pkvaultAge.keygen(secret);
  assert.equal(shared.identity, legacy.identity);
  assert.equal(shared.recipient, legacy.recipient);
  assert.deepEqual(Buffer.from(parseIdentity(shared.identity)), secret);
  assert.equal(recipientFromIdentity(shared.identity), shared.recipient);
  assert.deepEqual(Buffer.from(parseRecipient(shared.recipient)), legacy.scalar.length === 32 ? pkvaultAge.decodeRecipient(legacy.recipient) : null);
});

test("pkvault integration reads an age payload built around the package header", () => {
  const secret = createHash("sha256").update("node-age-reader").digest();
  const identity = createRecipientIdentityFromSecret(secret);
  const fileKey = Uint8Array.from({ length: 16 }, (_, index) => index);
  const ephemeral = Uint8Array.from({ length: 32 }, (_, index) => 0x20 + index);
  const header = ageInternals.encryptAgeHeader(fileKey, [identity.recipient], (length) => {
    assert.equal(length, 32);
    return ephemeral;
  });

  const plaintext = createHash("sha256").update("age payload").digest();
  const nonce16 = Buffer.alloc(16, 0x44);
  const payloadKey = Buffer.from(hkdfSync("sha256", fileKey, nonce16, Buffer.from("payload"), 32));
  const chunkNonce = Buffer.alloc(12);
  chunkNonce[11] = 1;
  const cipher = createCipheriv("chacha20-poly1305", payloadKey, chunkNonce, { authTagLength: 16 });
  const body = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const ageFile = Buffer.concat([Buffer.from(header), nonce16, body]);
  assert.deepEqual(pkvaultAge.decrypt(ageFile, secret, 1), plaintext);
});

test("frozen external age CLI output opens in package and independent pkvault readers", () => {
  assert.equal(sha(externalAgeBytes), externalAge.ciphertext_sha256);
  const secret = Buffer.from(externalAge.secret_key_hex, "hex");
  const expectedPlaintext = Buffer.from(externalAge.plaintext_hex, "hex");
  assert.deepEqual(pkvaultAge.decrypt(externalAgeBytes, secret, 1), expectedPlaintext);

  let position = 0;
  let headerEnd = -1;
  while (position < externalAgeBytes.length) {
    const newline = externalAgeBytes.indexOf(0x0a, position);
    assert.notEqual(newline, -1);
    if (externalAgeBytes.subarray(position, newline).toString().startsWith("--- ")) { headerEnd = newline + 1; break; }
    position = newline + 1;
  }
  assert.notEqual(headerEnd, -1);
  const fileKey = ageHeader.open(externalAgeBytes.subarray(0, headerEnd), externalAge.identity);
  const nonce16 = externalAgeBytes.subarray(headerEnd, headerEnd + 16);
  const body = externalAgeBytes.subarray(headerEnd + 16);
  const payloadKey = Buffer.from(hkdfSync("sha256", fileKey, nonce16, Buffer.from("payload"), 32));
  const chunkNonce = Buffer.alloc(12);
  chunkNonce[11] = 1;
  const decipher = createDecipheriv("chacha20-poly1305", payloadKey, chunkNonce, { authTagLength: 16 });
  decipher.setAuthTag(body.subarray(-16));
  const plaintext = Buffer.concat([decipher.update(body.subarray(0, -16)), decipher.final()]);
  assert.deepEqual(plaintext, expectedPlaintext);
  fileKey.fill(0);
  payloadKey.fill(0);
});

test("strict age reader rejects a foreign stanza even after a matching recipient", () => {
  const secret = createHash("sha256").update("strict-age-reader").digest();
  const identity = createRecipientIdentityFromSecret(secret);
  const fileKey = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
  const base = new TextDecoder().decode(ageInternals.encryptAgeHeader(fileKey, [identity.recipient], () => new Uint8Array(32).fill(7)));
  const marker = base.lastIndexOf("--- ");
  assert.notEqual(marker, -1);
  const authenticated = `${base.slice(0, marker)}-> future-recipient test\nAAAA\n---`;
  const macKey = Buffer.from(hkdfSync("sha256", fileKey, Buffer.alloc(0), Buffer.from("header"), 32));
  const mac = createHmac("sha256", macKey).update(authenticated).digest("base64").replace(/=+$/, "");
  const header = new TextEncoder().encode(`${authenticated} ${mac}\n`);
  throwsCode(() => ageInternals.decryptAgeHeader(header, identity.identity), "E_AGE_HEADER_RECIPIENT");
});

for (const [label, api] of [["browser ESM bundle", { openFileEnvelope, decryptChunk, finalizeEnvelope }], ["Node CJS bundle", cjs]]) {
  test(`${label} opens the frozen PKFILE1 vector`, () => {
    const header = b64(vector.file.header_base64);
    assert.equal(sha(header), vector.file.header_sha256);
    const state = api.openFileEnvelope({ identity: vector.identity.identity, header });
    assert.deepEqual(state.metadata, vector.file.metadata);
    assert.equal(state.chunkCount, 2);
    for (const entry of vector.chunks) {
      const ciphertext = b64(entry.ciphertext_base64);
      assert.equal(sha(ciphertext), entry.ciphertext_sha256);
      const plaintext = api.decryptChunk({ state, index: entry.index, ciphertext });
      assert.equal(sha(plaintext), entry.plaintext_sha256);
      if (entry.plaintext_hex) assert.equal(Buffer.from(plaintext).toString("hex"), entry.plaintext_hex);
    }
    api.finalizeEnvelope(state);
  });
}

test("every published tampering-vector case executes and fails closed", () => {
  assert.equal(tamperingVector.cases.length, 9);
  const header = b64(vector.file.header_base64);
  const chunks = vector.chunks.map((entry) => b64(entry.ciphertext_base64));
  const open = (candidateHeader = header) => openFileEnvelope({ identity: vector.identity.identity, header: candidateHeader });
  for (const entry of tamperingVector.cases) {
    switch (entry.operation) {
      case "open_wrong_identity":
        throwsCode(() => openFileEnvelope({ identity: tamperingVector.wrong_identity, header }), entry.expected_code);
        break;
      case "xor_header_byte": {
        const mutated = new Uint8Array(header);
        mutated[mutated.length - entry.offset_from_end] ^= entry.xor;
        throwsCode(() => open(mutated), entry.expected_code);
        break;
      }
      case "xor_chunk_byte": {
        const mutated = new Uint8Array(chunks[entry.chunk]);
        mutated[mutated.length - entry.offset_from_end] ^= entry.xor;
        throwsCode(() => decryptChunk({ state: open(), index: entry.chunk, ciphertext: mutated }), entry.expected_code);
        break;
      }
      case "truncate_chunk":
        throwsCode(() => decryptChunk({ state: open(), index: entry.chunk, ciphertext: chunks[entry.chunk].subarray(0, -entry.bytes) }), entry.expected_code);
        break;
      case "extend_chunk":
        throwsCode(() => decryptChunk({ state: open(), index: entry.chunk, ciphertext: new Uint8Array([...chunks[entry.chunk], ...hex(entry.hex)]) }), entry.expected_code);
        break;
      case "present_chunk_at_index":
        throwsCode(() => decryptChunk({ state: open(), index: entry.index, ciphertext: chunks[entry.chunk] }), entry.expected_code);
        break;
      case "omit_chunk_then_finalize": {
        const state = open();
        for (const item of vector.chunks) if (item.index !== entry.omit)
          decryptChunk({ state, index: item.index, ciphertext: chunks[item.index] });
        throwsCode(() => finalizeEnvelope(state), entry.expected_code);
        disposeEnvelope(state);
        break;
      }
      case "substitute_same_geometry_file": {
        const other = createFileEncryption({
          recipient: vector.identity.recipient,
          plaintextSize: vector.file.plaintext_size,
          chunkSize: vector.file.chunk_size,
          metadata: { name: "other.bin" },
        });
        const substitute = encryptChunk({ state: other, index: entry.chunk, plaintext: new Uint8Array(vector.file.chunk_size) });
        throwsCode(() => decryptChunk({ state: open(), index: entry.chunk, ciphertext: substitute }), entry.expected_code);
        disposeEnvelope(other);
        break;
      }
      case "assert_retry_nonce_distinct": {
        const state = createFileEncryption({ recipient: vector.identity.recipient, plaintextSize: vector.file.chunk_size, chunkSize: vector.file.chunk_size, metadata: { name: "retry.bin" } });
        const plaintext = new Uint8Array(vector.file.chunk_size);
        const first = encryptChunk({ state, index: entry.chunk, plaintext });
        const second = encryptChunk({ state, index: entry.chunk, plaintext });
        assert.notDeepEqual(first.subarray(0, 24), second.subarray(0, 24), entry.id);
        disposeEnvelope(state);
        break;
      }
      default:
        assert.fail(`unimplemented tampering-vector operation: ${entry.operation}`);
    }
  }
});

test("streaming round-trip, retry, and empty files do not require whole-file buffering", () => {
  const identity = createRecipientIdentity();
  for (const size of [0, 2 * 65536 + 17, 8 * 1024 * 1024 + 3]) {
    const encryption = createFileEncryption({
      recipient: identity.recipient,
      plaintextSize: size,
      chunkSize: 65536,
      metadata: { name: `file-${size}.bin` },
    });
    const plaintextChunks = chunksFor(encryption, (index, length) => Uint8Array.from({ length }, (_, offset) => (index + offset) & 0xff));
    const ciphertextChunks = plaintextChunks.map((plaintext, index) => encryptChunk({ state: encryption, index, plaintext }));
    const retry = encryptChunk({ state: encryption, index: 0, plaintext: plaintextChunks[0] });
    assert.notDeepEqual(retry.subarray(0, 24), ciphertextChunks[0].subarray(0, 24), "retry must use a fresh XChaCha nonce");
    finalizeEnvelope(encryption);

    const decryption = openFileEnvelope({ identity: identity.identity, header: encryption.header });
    for (let index = 0; index < ciphertextChunks.length; index++) {
      assert.deepEqual(decryptChunk({ state: decryption, index, ciphertext: ciphertextChunks[index] }), plaintextChunks[index]);
    }
    finalizeEnvelope(decryption);

    // A multipart adapter may atomically replace an index with a freshly
    // encrypted retry. Both the original and replacement must authenticate,
    // while the replacement nonce must be independent.
    const resumed = openFileEnvelope({ identity: identity.identity, header: encryption.header });
    assert.deepEqual(decryptChunk({ state: resumed, index: 0, ciphertext: retry }), plaintextChunks[0]);
    for (let index = 1; index < ciphertextChunks.length; index++) {
      decryptChunk({ state: resumed, index, ciphertext: ciphertextChunks[index] });
    }
    finalizeEnvelope(resumed);
  }
});

test("filename and file metadata are encrypted", () => {
  const identity = createRecipientIdentity();
  const marker = "private-client-name-7f3d.pdf";
  const state = createFileEncryption({
    recipient: identity.recipient,
    plaintextSize: 0,
    metadata: { name: marker, mediaType: "application/pdf", lastModified: 1234 },
  });
  assert.equal(Buffer.from(state.header).includes(Buffer.from(marker)), false);
  assert.equal(Buffer.from(state.header).includes(Buffer.from("application/pdf")), false);
  const ciphertext = encryptChunk({ state, index: 0, plaintext: new Uint8Array() });
  finalizeEnvelope(state);
  const opened = openFileEnvelope({ identity: identity.identity, header: state.header });
  assert.deepEqual(opened.metadata, { name: marker, mediaType: "application/pdf", lastModified: 1234 });
  decryptChunk({ state: opened, index: 0, ciphertext });
  finalizeEnvelope(opened);
});

test("metadata filenames are portable single components, never paths or device names", () => {
  const recipient = createRecipientIdentity().recipient;
  const options = (name) => ({ recipient, plaintextSize: 0, metadata: { name } });
  for (const name of ["../../.ssh/authorized_keys", "..\\..\\boot.ini", "/etc/passwd", "C:\\boot.ini", ".", "..", "NUL.txt", "report. "])
    throwsCode(() => createFileEncryption(options(name)), "E_METADATA");
  const active = createFileEncryption(options("safe report.pdf"));
  disposeEnvelope(active);
  throwsCode(() => encryptChunk({ state: active, index: 0, plaintext: new Uint8Array() }), "E_STATE");
});

test("metadata encoding is explicit, canonical, and rejects unknown or non-scalar input", () => {
  const identity = createRecipientIdentity();
  const base = { recipient: identity.recipient, plaintextSize: 0 };
  throwsCode(() => createFileEncryption({ ...base, metadata: { name: "x", unexpected: true } }), "E_METADATA");
  throwsCode(() => createFileEncryption({ ...base, metadata: { name: "bad\ud800.pdf" } }), "E_METADATA");
  const metadata = { name: 'quote " only.pdf', mediaType: 'text/x-"quoted"\\value' };
  const state = createFileEncryption({ ...base, metadata });
  const ciphertext = encryptChunk({ state, index: 0, plaintext: new Uint8Array() });
  finalizeEnvelope(state);
  const opened = openFileEnvelope({ identity: identity.identity, header: state.header });
  assert.deepEqual(opened.metadata, { ...metadata, lastModified: null });
  decryptChunk({ state: opened, index: 0, ciphertext });
  finalizeEnvelope(opened);
});

test("finalization and disposal overwrite retained file-key bytes", () => {
  const recipient = createRecipientIdentity().recipient;
  const make = () => {
    const fileKey = new Uint8Array(16).fill(0x11);
    const ephemeral = new Uint8Array(32).fill(0x33);
    const draws = [fileKey, new Uint8Array(16).fill(0x22), ephemeral, new Uint8Array(24).fill(0x44), new Uint8Array(24).fill(0x55)];
    const state = fileInternals.createFileEncryptionWithRandom({ recipient, plaintextSize: 0, metadata: { name: "wipe.bin" } }, (length) => {
      const value = draws.shift();
      assert.equal(value?.length, length);
      return value;
    });
    assert.ok(ephemeral.every((byte) => byte === 0), "age ephemeral secret should be overwritten immediately");
    return { state, fileKey };
  };

  const completed = make();
  encryptSourceChunk({ state: completed.state, index: 0, plaintext: new Uint8Array() });
  finalizeSourceEnvelope(completed.state);
  assert.ok(completed.fileKey.every((byte) => byte === 0));

  const abandoned = make();
  disposeSourceEnvelope(abandoned.state);
  assert.ok(abandoned.fileKey.every((byte) => byte === 0));
});

test("wrong recipients, non-canonical recipients, and mixed-case identities fail", () => {
  const owner = createRecipientIdentity();
  const stranger = createRecipientIdentity();
  const state = createFileEncryption({ recipient: owner.recipient, plaintextSize: 0, metadata: { name: "x" } });
  throwsCode(() => openFileEnvelope({ identity: stranger.identity, header: state.header }), "E_WRONG_RECIPIENT");
  throwsCode(() => parseRecipient(owner.recipient.toUpperCase()), "E_RECIPIENT");
  assert.deepEqual(parseIdentity(owner.identity.toLowerCase()), parseIdentity(owner.identity));
  throwsCode(() => parseIdentity(`${owner.identity.slice(0, 1).toLowerCase()}${owner.identity.slice(1)}`), "E_IDENTITY");
});

test("header and encrypted metadata tampering fail closed", () => {
  const identity = createRecipientIdentity();
  const state = createFileEncryption({ recipient: identity.recipient, plaintextSize: 10, metadata: { name: "secret.pdf" } });
  const tamperedMetadata = new Uint8Array(state.header);
  tamperedMetadata[tamperedMetadata.length - 1] ^= 1;
  throwsCode(() => openFileEnvelope({ identity: identity.identity, header: tamperedMetadata }), "E_ENVELOPE_AUTH");

  const tamperedGeometry = new Uint8Array(state.header);
  tamperedGeometry[15] ^= 1; // chunk_size, authenticated through metadata AAD
  assert.throws(() => openFileEnvelope({ identity: identity.identity, header: tamperedGeometry }),
    (error) => ["E_ENVELOPE_PARSE", "E_ENVELOPE_AUTH"].includes(error.code));
});

test("opened state is detached from the caller's mutable header buffer", () => {
  const identity = createRecipientIdentity();
  const encryption = createFileEncryption({ recipient: identity.recipient, plaintextSize: 65536, chunkSize: 65536, metadata: { name: "detached.bin" } });
  const plaintext = new Uint8Array(65536).fill(0x5a);
  const ciphertext = encryptChunk({ state: encryption, index: 0, plaintext });
  finalizeEnvelope(encryption);

  const callerHeader = new Uint8Array(encryption.header);
  const opened = openFileEnvelope({ identity: identity.identity, header: callerHeader });
  callerHeader.fill(0);
  assert.equal(new TextDecoder().decode(opened.header.subarray(0, 8)), "PKFILE1\n");
  assert.deepEqual(decryptChunk({ state: opened, index: 0, ciphertext }), plaintext);
  finalizeEnvelope(opened);
});

test("chunk tampering, truncation, extension, and wrong index fail closed", () => {
  const identity = createRecipientIdentity();
  const encryption = createFileEncryption({ recipient: identity.recipient, plaintextSize: 2 * 65536, chunkSize: 65536, metadata: { name: "two.bin" } });
  const [plain0, plain1] = chunksFor(encryption);
  const chunk0 = encryptChunk({ state: encryption, index: 0, plaintext: plain0 });
  const chunk1 = encryptChunk({ state: encryption, index: 1, plaintext: plain1 });
  finalizeEnvelope(encryption);

  const tampered = new Uint8Array(chunk0);
  tampered[tampered.length - 1] ^= 1;
  throwsCode(() => decryptChunk({ state: openFileEnvelope({ identity: identity.identity, header: encryption.header }), index: 0, ciphertext: tampered }), "E_CHUNK_AUTH");
  throwsCode(() => decryptChunk({ state: openFileEnvelope({ identity: identity.identity, header: encryption.header }), index: 0, ciphertext: chunk0.subarray(0, -1) }), "E_CHUNK_SIZE");
  throwsCode(() => decryptChunk({ state: openFileEnvelope({ identity: identity.identity, header: encryption.header }), index: 0, ciphertext: new Uint8Array([...chunk0, 0]) }), "E_CHUNK_SIZE");
  throwsCode(() => decryptChunk({ state: openFileEnvelope({ identity: identity.identity, header: encryption.header }), index: 1, ciphertext: chunk0 }), "E_CHUNK_AUTH");

  const valid = openFileEnvelope({ identity: identity.identity, header: encryption.header });
  decryptChunk({ state: valid, index: 0, ciphertext: chunk0 });
  decryptChunk({ state: valid, index: 1, ciphertext: chunk1 });
  finalizeEnvelope(valid);
});

test("cross-file chunk substitution fails even with the same recipient and geometry", () => {
  const identity = createRecipientIdentity();
  const make = (name, fill) => {
    const state = createFileEncryption({ recipient: identity.recipient, plaintextSize: 65536, chunkSize: 65536, metadata: { name } });
    const ciphertext = encryptChunk({ state, index: 0, plaintext: new Uint8Array(65536).fill(fill) });
    finalizeEnvelope(state);
    return { state, ciphertext };
  };
  const a = make("a.bin", 1);
  const b = make("b.bin", 2);
  throwsCode(() => decryptChunk({ state: openFileEnvelope({ identity: identity.identity, header: b.state.header }), index: 0, ciphertext: a.ciphertext }), "E_CHUNK_AUTH");
});

test("finalization detects missing chunks after an interrupted resume", () => {
  const identity = createRecipientIdentity();
  const encryption = createFileEncryption({ recipient: identity.recipient, plaintextSize: 3 * 65536, chunkSize: 65536, metadata: { name: "resume.bin" } });
  const chunks = chunksFor(encryption);
  const ciphertext0 = encryptChunk({ state: encryption, index: 0, plaintext: chunks[0] });
  encryptChunk({ state: encryption, index: 2, plaintext: chunks[2] });
  throwsCode(() => finalizeEnvelope(encryption), "E_ENVELOPE_INCOMPLETE");

  const decryption = openFileEnvelope({ identity: identity.identity, header: encryption.header });
  decryptChunk({ state: decryption, index: 0, ciphertext: ciphertext0 });
  throwsCode(() => finalizeEnvelope(decryption), "E_ENVELOPE_INCOMPLETE");
});

test("openFileEnvelope accepts an external unwrapFileKey instead of an identity", () => {
  const identity = createRecipientIdentity();
  const state = createFileEncryption({ recipient: identity.recipient, plaintextSize: 5, metadata: { name: "agent.bin" } });
  const ciphertext = encryptChunk({ state, index: 0, plaintext: new Uint8Array([9, 8, 7, 6, 5]) });
  finalizeEnvelope(state);

  // exactly-one-of validation
  throwsCode(() => openFileEnvelope({ header: state.header }), "E_INPUT");
  throwsCode(() => openFileEnvelope({ identity: identity.identity, unwrapFileKey: () => new Uint8Array(16), header: state.header }), "E_INPUT");

  // callback path: unwrap out-of-band (models the agent holding the scalar),
  // and prove the package copies the key — the callback wipes its buffer.
  let sawHeaderCopy = null;
  const unwrapFileKey = (ageHeader) => {
    sawHeaderCopy = ageHeader;
    const fileKey = ageInternals.decryptAgeHeader(ageHeader, identity.identity);
    const shared = new Uint8Array(fileKey);
    fileKey.fill(0);
    return shared;
  };
  const opened = openFileEnvelope({ unwrapFileKey, header: state.header });
  sawHeaderCopy.fill(0); // mutating the copy must not affect the opened state
  const plaintext = decryptChunk({ state: opened, index: 0, ciphertext });
  assert.deepEqual(Array.from(plaintext), [9, 8, 7, 6, 5]);
  finalizeEnvelope(opened);

  // wrong-length key from the callback is rejected before use
  assert.throws(
    () => openFileEnvelope({ unwrapFileKey: () => new Uint8Array(32), header: state.header }),
    (error) => /16 bytes/.test(error.message),
  );
});

test("file envelope age-header extraction is strict and detached for asynchronous holders", () => {
  const identity = createRecipientIdentity();
  const state = createFileEncryption({ recipient: identity.recipient, plaintextSize: 0, metadata: { name: "bridge.bin" } });
  const ciphertext = encryptChunk({ state, index: 0, plaintext: new Uint8Array() });
  finalizeEnvelope(state);

  const callerHeader = new Uint8Array(state.header);
  const extracted = extractFileEnvelopeAgeHeader(callerHeader);
  const expected = new Uint8Array(extracted);
  callerHeader.fill(0);
  assert.deepEqual(extracted, expected, "result must not alias the caller's header buffer");

  const opened = openFileEnvelope({
    header: state.header,
    unwrapFileKey: (received) => {
      assert.deepEqual(received, expected, "extraction must match the callback's canonical age header");
      return ageInternals.decryptAgeHeader(received, identity.identity);
    },
  });
  decryptChunk({ state: opened, index: 0, ciphertext });
  finalizeEnvelope(opened);

  throwsCode(() => extractFileEnvelopeAgeHeader(state.header.subarray(0, state.header.length - 1)), "E_ENVELOPE_PARSE");
  assert.equal(typeof cjs.extractFileEnvelopeAgeHeader, "function");
});
