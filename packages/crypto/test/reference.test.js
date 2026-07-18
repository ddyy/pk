import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { readVectorWithIndependentNodeImplementation } from "./reference-reader.mjs";

const vector = JSON.parse(readFileSync(new URL("../vectors/file-v1.json", import.meta.url), "utf8"));

test("frozen PKFILE1 vector opens in the independent Node reference reader", () => {
  const result = readVectorWithIndependentNodeImplementation(vector);
  assert.deepEqual(result.metadata, vector.file.metadata);
  assert.equal(result.chunkSize, vector.file.chunk_size);
  assert.equal(result.plaintextSize, vector.file.plaintext_size);
  assert.equal(result.chunkCount, vector.file.chunk_count);
  assert.deepEqual(result.plaintextDigests, vector.chunks.map((chunk) => chunk.plaintext_sha256));
});
