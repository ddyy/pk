"use strict";
// seal/unseal suite: PKFILE1 single files (SPEC-FILE §7.1) anywhere on disk.
// Recipient defaulting (flags → manifest → self), atomic outputs, tamper and
// truncation refusals, and the agent path (op:"unseal-file") end to end.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const cli = require("../src/cli.js");
const age = require("../src/age.js");

const scalarFor = (tag) => crypto.createHash("sha256").update(`pkvault-pkfile-${tag}`).digest();
const A = age.keygen(scalarFor("A"));
const B = age.keygen(scalarFor("B"));
const envA = { PKVAULT_IDENTITY: A.identity };
const envB = { PKVAULT_IDENTITY: B.identity };

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "pkvault-pkfile-"));
function mkIo() {
  const lines = [];
  return { out: (s) => lines.push(s), interactive: true, confirm: () => true, txnOpts: { isTracked: () => false }, lines, text: () => lines.join("\n") };
}
const throwsCode = (fn, code) => assert.throws(fn, (e) => {
  assert.equal(e.code, code, e.message);
  return true;
});

test("seal/unseal round-trips outside any repo, defaulting to self", () => {
  const cwd = tmp();
  const payload = crypto.randomBytes(2 * 1024 * 1024 + 37); // multi-chunk + ragged tail
  fs.writeFileSync(path.join(cwd, "dump.bin"), payload);
  const io = mkIo();
  cli.seal({ cwd, io, env: envA, file: "dump.bin" });
  assert.match(io.text(), /you only/, "self-default is stated");
  assert.ok(fs.existsSync(path.join(cwd, "dump.bin.pkfile")));
  const sealed = fs.readFileSync(path.join(cwd, "dump.bin.pkfile"));
  assert.ok(!sealed.includes(payload.subarray(0, 64)), "payload bytes are not in the sealed file");

  fs.unlinkSync(path.join(cwd, "dump.bin"));
  cli.unseal({ cwd, io: mkIo(), env: envA, file: "dump.bin.pkfile" });
  assert.deepEqual(fs.readFileSync(path.join(cwd, "dump.bin")), payload, "output name comes from sealed metadata");
  assert.equal(fs.statSync(path.join(cwd, "dump.bin")).mode & 0o777, 0o600);
});

test("empty files seal and unseal", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "empty"), "");
  cli.seal({ cwd, io: mkIo(), env: envA, file: "empty", to: "empty.pkfile" });
  fs.unlinkSync(path.join(cwd, "empty"));
  cli.unseal({ cwd, io: mkIo(), env: envA, file: "empty.pkfile" });
  assert.equal(fs.readFileSync(path.join(cwd, "empty")).length, 0);
});

test("explicit --recipient seals to someone else; the sealer cannot unseal", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "note.txt"), "for bob");
  cli.seal({ cwd, io: mkIo(), env: envA, file: "note.txt", recipients: [B.recipient] });
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envA, file: "note.txt.pkfile", to: "out.txt" }), "E_WRONG_RECIPIENT");
  cli.unseal({ cwd, io: mkIo(), env: envB, file: "note.txt.pkfile", to: "out.txt" });
  assert.equal(fs.readFileSync(path.join(cwd, "out.txt"), "utf8"), "for bob");
});

test("inside a repo, seal defaults to the manifest recipients", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, ".env"), "X=1\n");
  cli.init({ cwd, io: mkIo(), label: "alice", recipient: A.recipient });
  fs.writeFileSync(path.join(cwd, "report.pdf"), crypto.randomBytes(1024));
  const io = mkIo();
  cli.seal({ cwd, io, env: envA, file: "report.pdf" });
  assert.match(io.text(), /manifest recipient/, "manifest source is stated");
  cli.unseal({ cwd, io: mkIo(), env: envA, file: "report.pdf.pkfile", to: "report.copy.pdf" });
  assert.deepEqual(fs.readFileSync(path.join(cwd, "report.copy.pdf")), fs.readFileSync(path.join(cwd, "report.pdf")));
});

test("outputs refuse to overwrite without --force; input==output refused", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "a"), "data");
  fs.writeFileSync(path.join(cwd, "a.pkfile"), "existing");
  throwsCode(() => cli.seal({ cwd, io: mkIo(), env: envA, file: "a" }), "E_EXISTS");
  cli.seal({ cwd, io: mkIo(), env: envA, file: "a", force: true });
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envA, file: "a.pkfile" }), "E_EXISTS");
  cli.unseal({ cwd, io: mkIo(), env: envA, file: "a.pkfile", force: true });
  throwsCode(() => cli.seal({ cwd, io: mkIo(), env: envA, file: "a", to: "a" }), "E_PATH_RESERVED");
});

test("tampered and truncated sealed files fail closed", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "x"), crypto.randomBytes(70000)); // 2 chunks at 64KiB? no — 1MiB default chunk, single chunk
  cli.seal({ cwd, io: mkIo(), env: envA, file: "x" });
  const sealedPath = path.join(cwd, "x.pkfile");
  const sealed = fs.readFileSync(sealedPath);

  const flipped = Buffer.from(sealed);
  flipped[flipped.length - 1] ^= 1;
  fs.writeFileSync(sealedPath, flipped);
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envA, file: "x.pkfile", to: "y" }), "E_CHUNK_AUTH");

  fs.writeFileSync(sealedPath, sealed.subarray(0, sealed.length - 5));
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envA, file: "x.pkfile", to: "y" }), "E_ENVELOPE_PARSE");

  fs.writeFileSync(sealedPath, Buffer.concat([sealed, Buffer.from([0])]));
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envA, file: "x.pkfile", to: "y" }), "E_ENVELOPE_PARSE");
  assert.ok(!fs.existsSync(path.join(cwd, "y")), "no partial plaintext left behind");
});

test("failed unseal leaves no temp files", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "x"), "secret");
  cli.seal({ cwd, io: mkIo(), env: envA, file: "x" });
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envB, file: "x.pkfile", to: "y" }), "E_WRONG_RECIPIENT");
  const leftovers = fs.readdirSync(cwd).filter((f) => f.includes("tmp"));
  assert.deepEqual(leftovers, []);
});

test("aliases of the input are refused: hard links and case-folded names", () => {
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "Secret.txt"), "plaintext");
  fs.linkSync(path.join(cwd, "Secret.txt"), path.join(cwd, "hardlink.txt"));
  // hard link to the input — string-distinct, same inode; must refuse even with --force
  throwsCode(() => cli.seal({ cwd, io: mkIo(), env: envA, file: "Secret.txt", to: "hardlink.txt", force: true }), "E_PATH_RESERVED");

  const caseInsensitive = fs.existsSync(path.join(cwd, "secret.txt"));
  if (caseInsensitive) {
    // macOS-default APFS: secret.txt IS Secret.txt; the reviewer's original
    // reproduction destroyed the plaintext input
    throwsCode(() => cli.seal({ cwd, io: mkIo(), env: envA, file: "Secret.txt", to: "secret.txt", force: true }), "E_PATH_RESERVED");
  }
  assert.equal(fs.readFileSync(path.join(cwd, "Secret.txt"), "utf8"), "plaintext", "input survives all refusals");

  // unseal side: sealed file aliased as the output name
  cli.seal({ cwd, io: mkIo(), env: envA, file: "Secret.txt" });
  fs.linkSync(path.join(cwd, "Secret.txt.pkfile"), path.join(cwd, "alias.out"));
  throwsCode(() => cli.unseal({ cwd, io: mkIo(), env: envA, file: "Secret.txt.pkfile", to: "alias.out", force: true }), "E_PATH_RESERVED");
});

test("no-force install never replaces a destination created after the precheck", () => {
  // Reach the actual race window: the destination appears AFTER the
  // existsSync precheck, immediately before the link(2) install. The
  // no-replace install must fail E_EXISTS rather than clobber.
  const cwd = tmp();
  fs.writeFileSync(path.join(cwd, "in"), "data");
  const outPath = path.join(cwd, "out");
  const realLink = fs.linkSync;
  let raced = false;
  fs.linkSync = (src, dest) => {
    if (!raced && path.resolve(String(dest)) === outPath) {
      raced = true;
      fs.writeFileSync(outPath, "concurrent"); // the racing process wins here
    }
    return realLink.call(fs, src, dest);
  };
  try {
    throwsCode(() => cli.seal({ cwd, io: mkIo(), env: envA, file: "in", to: "out" }), "E_EXISTS");
  } finally {
    fs.linkSync = realLink;
  }
  assert.ok(raced, "the race path was actually exercised");
  assert.equal(fs.readFileSync(outPath, "utf8"), "concurrent", "concurrently created destination survives");
  assert.deepEqual(fs.readdirSync(cwd).filter((f) => f.includes("tmp")), [], "no temp litter");
});
