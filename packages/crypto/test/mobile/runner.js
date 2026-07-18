import {
  createFileEncryption,
  createRecipientIdentity,
  decryptChunk,
  disposeEnvelope,
  encryptChunk,
  finalizeEnvelope,
  openFileEnvelope,
} from "../../dist/index.js";

const output = document.querySelector("#output");
const fileInput = document.querySelector("#file");
const backgroundInput = document.querySelector("#background");
const runButton = document.querySelector("#run");

const openDb = () => new Promise((resolve, reject) => {
  const request = indexedDB.open("pk-crypto-mobile-test", 1);
  request.onupgradeneeded = () => request.result.createObjectStore("chunks");
  request.onerror = () => reject(request.error);
  request.onsuccess = () => resolve(request.result);
});

const transaction = (db, mode, operation) => new Promise((resolve, reject) => {
  const tx = db.transaction("chunks", mode);
  const store = tx.objectStore("chunks");
  const request = operation(store);
  request.onerror = () => reject(request.error);
  request.onsuccess = () => resolve(request.result);
});

const heap = () => performance.memory?.usedJSHeapSize ?? null;

const waitForBackgroundCycle = (report) => new Promise((resolve) => {
  let hiddenAt;
  const onVisibilityChange = () => {
    if (document.visibilityState === "hidden" && hiddenAt === undefined) {
      hiddenAt = Date.now();
      report.backgroundedAt = new Date(hiddenAt).toISOString();
      return;
    }
    if (document.visibilityState === "visible" && hiddenAt !== undefined) {
      const resumedAt = Date.now();
      report.resumedAt = new Date(resumedAt).toISOString();
      report.backgroundMilliseconds = resumedAt - hiddenAt;
      report.backgroundObserved = true;
      document.removeEventListener("visibilitychange", onVisibilityChange);
      resolve();
    }
  };
  document.addEventListener("visibilitychange", onVisibilityChange);
  output.textContent = "First chunk encrypted. Background the browser now, wait 10–30 seconds, then return.";
});

runButton.addEventListener("click", async () => {
  const file = fileInput.files[0];
  if (!file) return;
  const backgroundRequested = backgroundInput.checked;
  runButton.disabled = true;
  const report = {
    userAgent: navigator.userAgent,
    fileSize: file.size,
    fileType: file.type,
    chunkSize: 1024 * 1024,
    startedAt: new Date().toISOString(),
    maxObservedHeapBytes: heap(),
    mode: backgroundRequested ? "background-resume" : "foreground",
    backgroundObserved: false,
  };
  let encryption;
  let decryption;
  let header;
  try {
    const db = await openDb();
    await transaction(db, "readwrite", (store) => store.clear());
    const identity = createRecipientIdentity();
    encryption = createFileEncryption({
      recipient: identity.recipient,
      plaintextSize: file.size,
      chunkSize: report.chunkSize,
      metadata: { name: file.name, mediaType: file.type || "application/octet-stream", lastModified: file.lastModified },
    });
    const encryptStart = performance.now();
    for (let index = 0; index < encryption.chunkCount; index++) {
      const start = index * encryption.chunkSize;
      const plaintext = new Uint8Array(await file.slice(start, start + encryption.chunkSize).arrayBuffer());
      const ciphertext = encryptChunk({ state: encryption, index, plaintext });
      await transaction(db, "readwrite", (store) => store.put(ciphertext, index));
      report.maxObservedHeapBytes = Math.max(report.maxObservedHeapBytes ?? 0, heap() ?? 0) || null;
      output.textContent = `Encrypting ${index + 1}/${encryption.chunkCount}`;
      if (backgroundRequested && index === 0) await waitForBackgroundCycle(report);
    }
    header = encryption.header;
    finalizeEnvelope(encryption);
    encryption = null;
    report.encryptMilliseconds = Math.round(performance.now() - encryptStart);

    decryption = openFileEnvelope({ identity: identity.identity, header });
    const decryptStart = performance.now();
    let decryptedBytes = 0;
    for (let index = 0; index < decryption.chunkCount; index++) {
      const stored = await transaction(db, "readonly", (store) => store.get(index));
      const plaintext = decryptChunk({ state: decryption, index, ciphertext: new Uint8Array(stored) });
      decryptedBytes += plaintext.length;
      report.maxObservedHeapBytes = Math.max(report.maxObservedHeapBytes ?? 0, heap() ?? 0) || null;
      output.textContent = `Decrypting ${index + 1}/${decryption.chunkCount}`;
    }
    finalizeEnvelope(decryption);
    decryption = null;
    report.decryptMilliseconds = Math.round(performance.now() - decryptStart);
    report.decryptedBytes = decryptedBytes;
    report.completedAt = new Date().toISOString();
    report.success = decryptedBytes === file.size;
    output.textContent = JSON.stringify(report, null, 2);
    db.close();
  } catch (error) {
    report.success = false;
    report.error = `${error?.code ?? error?.name ?? "Error"}: ${error?.message ?? error}`;
    output.textContent = JSON.stringify(report, null, 2);
  } finally {
    if (encryption) disposeEnvelope(encryption);
    if (decryption) disposeEnvelope(decryption);
    runButton.disabled = false;
  }
});
