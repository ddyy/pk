// Maintainer-only interoperability fixture. Requires the external age CLI.
// The output is intentionally nondeterministic and is committed as a frozen
// external-writer artifact; normal tests never regenerate it.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const vector = JSON.parse(readFileSync(new URL("../vectors/file-v1.json", import.meta.url), "utf8"));
const plaintext = createHash("sha256").update("external age CLI interoperability fixture").digest();
const version = spawnSync("age", ["--version"], { encoding: "utf8" });
if (version.status !== 0) throw new Error(version.stderr || "age --version failed");
const derived = spawnSync("age-keygen", ["-y"], { input: `${vector.identity.identity}\n`, encoding: "utf8" });
if (derived.status !== 0) throw new Error(derived.stderr || "age-keygen -y failed");
if (derived.stdout.trim() !== vector.identity.recipient) throw new Error("age-keygen derived a different recipient");
const encrypted = spawnSync("age", ["-r", vector.identity.recipient], { input: plaintext, maxBuffer: 1024 * 1024 });
if (encrypted.status !== 0) throw new Error(encrypted.stderr?.toString() || "age encryption failed");
writeFileSync(new URL("../vectors/age-cli-v1.age", import.meta.url), encrypted.stdout);
writeFileSync(new URL("../vectors/age-cli-v1.json", import.meta.url), JSON.stringify({
  note: "Frozen artifact written by the external age CLI, not by @pksuite/crypto.",
  writer: version.stdout.trim() || version.stderr.trim(),
  identity_verified_by: "age-keygen -y",
  identity: vector.identity.identity,
  recipient: vector.identity.recipient,
  secret_key_hex: vector.identity.secret_key,
  plaintext_hex: plaintext.toString("hex"),
  ciphertext_sha256: createHash("sha256").update(encrypted.stdout).digest("hex"),
}, null, 2) + "\n");
