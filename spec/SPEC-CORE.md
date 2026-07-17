# pk suite core — spec skeleton (draft 0.1, 2026-07-17)

The gate-1 document for pklinks and pkshare: no product M1 starts until every
`DECIDE` below is resolved. Settled items are marked `SETTLED` with their
rationale; this file is the single place those decisions live. Derivation
strings referenced here are registered in `derivation-registry.md`.

## 1. Threat model & metadata-leakage contract

### 1.1 Adversaries
- A1 server/operator compromise (reads D1/R2, serves responses)
- A2 extension compromise (reads extension storage, runs in its context)
- A3 network observer
- A4 actively compromised page origin (targets ceremony/decrypt pages)
- A5 local attacker with profile/filesystem read access

### 1.2 Leakage contract (state per adversary, per product)
- `SETTLED` A1 sees: row counts, timestamps, sizes, bucket partition ids
  (`HMAC(k_meta, name)`), URL-equality within a bucket. Never plaintext.
- `SETTLED` A1+A2 combined (or A5 in local-only mode, which yields ciphertext
  events + `k_index`): offline dictionary recovery of *guessable* URLs.
  Write-only still holds — no decryption capability exists in the extension.
  Mitigation: `key_version` rows + bucket-root rotation (§2.4).
- `SETTLED` A4 vs digest pinning: pinning is deploy-drift detection and
  deterrence, NOT protection — a compromised origin can serve clean bytes to
  the verifier and dirty bytes to victims. Out of scope v1; future path is a
  packaged/local loader.
- `DECIDE` enumerate pkshare Mode B leakage (link possession, R2 access
  patterns, password-KDF residual risk) in the same per-adversary format.

## 2. Identity & key hierarchy

- `SETTLED` Personal identity: pkvault `.wrap` blob, passkey-PRF KEK
  (`pkvault/kek/prf/v1`), age X25519 recipients. Identity *unwraps* shared
  roots; it is never the root of collaborative data (two users cannot HKDF
  their way from different identities to the same key).
- `SETTLED` Bucket/team root: 32 random bytes, sealed to every member via age
  (pkvault seal/reseal/rotate machinery). Product keys derive from the root:
  `pklinks/index/v1` → `k_index`, `pklinks/meta/v1` → `k_meta`,
  `pkshare/filekey/v1` → per-file wrap (final strings registered before M0
  code). Uniform for personal and shared buckets — one code path.
- `DECIDE` §2.3 Root-blob storage & backup: where sealed root blobs live
  (server table? inside the event log? both?), how a new device obtains them,
  and the recovery story given that identity alone no longer restores
  everything. Candidate: roots are `bucket-op` events in the log, so every
  replica and every `.pklinks` export carries them.
- `SETTLED` §2.4 Rotation: bucket-root rotation re-derives `k_index`/`k_meta`,
  reader re-uploads blind indexes under incremented `key_version`; old rows
  redacted after migration.
- `DECIDE` member removal semantics: rotation is forward-secrecy only — the
  removed member had decryption capability over prior ciphertext; state this
  or design re-encryption.

## 3. Event log (pklinks; pkshare reuses the envelope where it fits)

- `SETTLED` Everything is an encrypted event behind one storage-adapter
  interface: `capture`, `edit-meta`, `tombstone`, `redact`, `bucket-op`.
  Backends: browser cache (queue only, evictable), portable `.pklinks` file
  (= versioned serialized log; import = replay), Cloudflare sync adapter.
- `DECIDE` §3.2 Envelope format: bytes on the wire. Fields at minimum:
  `deviceId`, `seq` (per-device, idempotency + ordering), `bucket_hmac`,
  `type`, `key_version`, ciphertext. AEAD binds `bucket_hmac` + `url_hmac`
  (+ `deviceId`/`seq`?) as AAD so a server relabeling rows causes decryption
  failure. Merge rules: captures = union; `edit-meta` = LWW — define the
  clock (per-device seq? hybrid logical clock?).
- `SETTLED` §3.3 Deletion: `tombstone` hides; `redact` obligates every
  replica to drop payload bytes within the retention window, and the server
  to delete ciphertext. Append-only without redaction can never forget a URL.
- `DECIDE` §3.4 Compaction: when replicas rewrite the log (redactions,
  superseded edits), and what `.pklinks` export includes.
- `DECIDE` §3.5 Mode-1 plumbing: extension ↔ reader are different origins, no
  shared storage. Default answer: FSA-file-backed PWA reader (Chromium now,
  v1.x), events via runtime messaging; fallback: reader as extension page.
  Pick one, spec the failure modes (reader never opened; queue eviction).

## 4. Sync protocol (mode 2)

- `SETTLED` Sync = log replication: monotonic server cursor, pagination,
  idempotent appends keyed by (`deviceId`, `seq`), tombstone/redact
  propagation with retention window, then hard delete.
- `DECIDE` cursor format, page size, retention window length, and conflict
  response when a device replays (`seq` regression).

## 5. Authentication & authorization

- `SETTLED` Scoped bearer device tokens, minted by the provisioning ceremony
  in the reader/admin: pklinks `save-only` (append capture events only),
  reader token (full: delete, revoke, token mgmt), pkshare `upload-only`.
  Passkeys unlock keys; tokens authenticate to Workers. No WebAuthn-to-server
  protocol in v1.
- `DECIDE` token format (random 256-bit vs signed/structured), storage
  (hash in D1), rotation/expiry policy, and the D1 token-table schema —
  precedes every Worker schema.

## 6. Wire formats

- `SETTLED` age v1 wire format kept (interop is the point); ChaCha20-Poly1305
  via `@noble/ciphers` (audited pure-JS) — WebCrypto lacks ChaCha; X25519 via
  WebCrypto where available, noble fallback per compat spike. Node impl in
  `apps/pkvault` is the reference and generates shared vectors.
- `SETTLED` Streaming: age STREAM for pkshare payloads (truncation-safe).
- `DECIDE` `.pklinks` container framing (magic, version, log encoding) and
  the pkshare R2 object layout (single object vs chunk-set).
- `DECIDE` pkshare Mode B password KDF: PBKDF2-SHA256 ≥600k baseline vs
  Argon2id-WASM on the decrypt page — spike outcome.

## 7. Canonicalization (pklinks)

- `SETTLED` Reject non-HTTP(S) and credentialed URLs. Lowercase scheme+host,
  strip fragment + `utm_*`/`fbclid`/`gclid`/`ref`, collapse trailing slash,
  sort query params. Original URL always inside ciphertext; captures are
  lossless, so canonicalization only tunes dedupe granularity.
- `DECIDE` exact tracking-param list v1 and whether it's frozen per
  `key_version` (changing it changes blind indexes for the same URL).

## 8. Enforcement invariants (pkshare)

- `SETTLED` Burn/count: one atomic conditional D1 update, object streams
  through the Worker via R2 binding — no presigned reads. Burn consumed on
  first byte; Range disabled for burn/counted objects. Senders always
  authenticated (§5); operator's D1 maps sender → object for abuse response.

## Open compat-spike inputs (gate 2)
noble-ChaCha throughput target (~100 MB/s?), WebCrypto X25519 matrix (MV3
worker / Safari), PRF in MV3 workers + Safari, PBKDF2 vs Argon2id-WASM, FSA
persistent-handle behavior across restarts.
