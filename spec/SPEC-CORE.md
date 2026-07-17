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
- `SETTLED` A1 sees: row counts, timestamps, sizes, random public bucket
  ids (partition activity, never names — names are inside sealed payloads),
  URL-equality within a bucket. Never plaintext.
- `SETTLED` A1+A2 combined (or A5 in local-only mode, which yields ciphertext
  events + `k_index`): offline dictionary recovery of *guessable* URLs.
  Mitigation: `key_version` rows + bucket-root rotation (§2.4).
- `SETTLED` A2 write-only boundary, stated precisely: **pre-compromise
  history stays confidential** (the extension cannot recover keys for
  stored events), but a compromised extension observes plaintext during
  every save it performs and can retain each transient seed before discard —
  **captures made while compromised are exposed**. "No decryption
  capability" is a claim about the past, not the present.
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
  (pkvault seal/reseal/rotate machinery). One write key derives from the
  root: `pklinks/index/v1` → `k_index` (final string registered before M0
  code; `k_meta` is withdrawn — random bucket ids obsolete HMAC name
  labels, and no cross-install name-equality feature justifies keeping
  them). **Payload keys never derive from roots**:
  event-payload keys derive from random per-event seeds (`pklinks/data/v1`,
  §3.2) and pkshare file keys are random per file, sealed to recipients via
  age — a root-derived symmetric payload key would give the write-only
  extension decrypt capability over all history, and would defeat per-file
  sealing/revocation. Uniform for personal and shared buckets — one code path.
- `SETTLED` §2.3 Root-blob storage: sealed roots travel as `bucket-op`
  events in the log, so every replica and every `.pklinks` export carries
  them — an archive plus your identity is always sufficient for recovery.
  **Root-distribution events use their own envelope sealed directly to
  member identities, never the event envelope** — encrypting them under a
  root-derived key is a bootstrap cycle (a new device cannot decrypt the
  event containing the root it needs). They must be discoverable before any
  root-derived value exists, so buckets are addressed by a **random public
  bucket id**, and bucket names live inside the encrypted payload.
- `SETTLED` §2.3c Root-distribution integrity **and authorship**: age's
  header MAC proves knowledge of the wrapped key, not who authored the
  envelope — any recipient can reauthor a multi-recipient envelope, and
  anyone knowing the public recipients can mint one (age deliberately
  provides confidentiality + ciphertext integrity, not sender
  authentication). Bucket authority is therefore anchored at creation: a
  per-bucket **admin signing key** (Ed25519), generated at bucket genesis,
  public half pinned by every member from the genesis bucket-op, secret
  half sealed to the admin identity. Every bucket-op carries a signature
  over `bucket_id ‖ root_version ‖ previous-op hash ‖ recipient-set
  commitment ‖ sealed-root hash`; members reject unsigned or wrongly
  signed operations. Without the signature the hash chain would provide
  only rollback detection after a locally pinned head — it cannot reject
  forged rotations.
- `SETTLED` §2.3d Epoch semantics: `key_version` tracks crypto rotation
  only, so it misses recipient-set changes that don't rotate `k_index`
  (adding a member). A monotonic **`bucket_epoch` advances on every root
  or recipient-set change**, is included in event AAD, and is compared
  **in the same conditional D1 write that appends** — one statement, never
  read-then-insert (with D1 read replication, unconstrained reads can be
  arbitrarily stale; the append path uses first-primary sessions). A
  stale-epoch extension must learn the current bucket-op chain before its
  appends land.
- `DECIDE` §2.3b root-distribution envelope framing, bucket-id size/format,
  and new-device bootstrap ordering (fetch bucket-ops by bucket id, unseal,
  then replay). `pklinks/meta/v1` is withdrawn (never shipped).
- `SETTLED` §2.4 Rotation & revocation — two distinct guarantees, named:
  - **Forward revocation** (default, cheap): rotate the root, reseal to
    remaining members, re-derive keys, re-upload blind indexes under
    incremented `key_version`. New events are protected. Old ciphertext
    remains readable to anyone who kept the old root or already copied
    ciphertext — rotation does NOT re-protect it.
  - **Retroactive rotation** (explicit, expensive): reader-driven
    decrypt-and-re-encrypt of every affected event/object under new keys,
    old rows redacted after migration. Offered as a deliberate operation
    with its cost stated, never implied by "rotate". Same two-guarantee
    framing applies to pkshare recipients (§8).
- `SETTLED` §2.4b Queued events across rotation — **reader-mediated
  salvage**: the extension cannot re-encrypt a queued old-epoch event (the
  seed is discarded) and cannot fetch bucket-ops itself (that requires a
  reader identity; provisioning supplies only recipients + `k_index`). So
  the Worker accepts old-epoch events into a **quarantine** table — never
  served in the live feed — and the reader, on next unlock, unseals each
  quarantined seed, re-encrypts under the current epoch, appends, and
  deletes the quarantine row. Saves keep working during rotation lag;
  nothing is silently lost. Caveat stated: quarantined events are sealed
  to the old recipient set until salvaged.
- `SETTLED` §2.4c New-member history: membership means **"from now on"** by
  default — the root grants `k_index` (and thus blind-index computation
  over history) but not historical per-event seeds. Granting history is an
  explicit reader-driven operation: rewrap each stored event's stanza set
  to include the new recipient and recompute its header MAC — payloads are
  never re-encrypted, so it's one cheap pass.

## 3. Event log (pklinks; pkshare reuses the envelope where it fits)

- `SETTLED` Everything is an encrypted event behind one storage-adapter
  interface: `capture`, `edit-meta`, `tombstone`, `redact`, `bucket-op`.
  Backends: browser cache (queue only, evictable), portable `.pklinks` file
  (= versioned serialized log; import = replay), Cloudflare sync adapter.
- `SETTLED` §3.2 Envelope construction: **hybrid seal, pk-native** — two
  constraints force it: age v1 exposes no application-controlled AAD, and a
  shared symmetric event key would let the write-only extension decrypt all
  history. Per event:
  1. generate a random **16-byte** event seed (CSPRNG) — age's X25519
     stanza wraps exactly a 16-byte file key (32-byte sealed body); a
     32-byte seed would make the stanza non-standard, and 128 bits is the
     same strength age assigns its own file keys;
  2. seal the seed to the bucket's age recipients, reusing age's stanza
     grammar **and header-MAC construction verbatim** — the header MAC
     authenticates the stanza set exactly as in an age file;
  3. derive the payload key: HKDF-SHA256(ikm=seed, salt=empty,
     info=`pklinks/data/v1`, L=32);
  4. encrypt with ChaCha20-Poly1305, **nonce = constant zero** — safe
     because the key is single-use (age's own file-key argument); a fresh
     key per event also removes cross-device nonce-collision concerns;
  5. AAD = canonical **length-delimited** encoding of:
     `pklinks/event/v1` ‖ envelope_version ‖ event_type ‖ key_version ‖
     bucket_epoch ‖ bucket_id ‖ url_hmac (optional, present for captures) ‖
     deviceId ‖ seq — every field authenticated, including label, type,
     key_version, and epoch;
  6. discard the seed. The extension can encrypt but never recover stored
     event keys; the reader unseals seeds with the identity.
  Ordering: `(deviceId, seq)` gives idempotency and per-device order only;
  LWW `edit-meta` events carry a hybrid logical clock with `deviceId` as
  the deterministic tie-breaker; captures merge by union.
- `DECIDE` §3.2b exact byte framing (stanza layout, length-prefix encoding,
  HLC encoding). **Blocks M0**, not M1 — nonce and AAD construction are
  part of the crypto core's public API. Deterministic envelope test
  vectors are published with the package and cross-checked by the Node
  reference; because X25519 stanzas use randomized ephemeral keys,
  whole-envelope vectors must fix **every** input: recipient identity,
  sender ephemeral scalar / RNG stream, event seed, plaintext, and all
  AAD fields.
- `SETTLED` §3.3 Deletion: `tombstone` hides; `redact` obligates every
  replica to drop payload bytes within the retention window, and the server
  to delete ciphertext. Append-only without redaction can never forget a URL.
  The guarantee is scoped to **cooperating replicas after synchronization** —
  offline replicas and previously exported archives are unreachable by
  construction. A durable anti-resurrection marker (redacted event ids)
  survives compaction, and the **server retains markers indefinitely** (they
  are compact) so stale clients can never re-upload deleted events.
  Importing an old archive into a replica that has the markers (or syncs)
  drops redacted events on replay. Honest limit: a *standalone* restore of a
  pre-redaction archive, with no marker set to consult, necessarily
  restores its historical state until it synchronizes.
- `DECIDE` §3.4 Compaction: when replicas rewrite the log (redactions,
  superseded edits), and what `.pklinks` export includes.
- `SETTLED` §3.5 Release scoping: first release ships modes 2+3 (CF sync +
  local replica + `.pklinks` archive). True local-only (mode 1) is v1.x and
  requires BOTH the FSA-backed vault and the extension→reader transport,
  shipped together — until then durable day-to-day operation needs a CF
  deployment, and docs say so.
- `DECIDE` §3.5b Mode-1 plumbing: extension ↔ reader are different origins,
  no shared storage. Default answer: FSA-file-backed PWA reader (Chromium),
  events via runtime messaging; fallback: reader as extension page. Pick
  one, spec the failure modes (reader never opened; queue eviction).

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
- `SETTLED` Bootstrap: the installer generates a strictly **one-use
  bootstrap token** (hash-only in D1, secret displayed exactly once) whose
  sole capability is creating the first **renewable admin token**. The admin
  token registers scoped tokens and can rotate itself; losing it means
  re-running the bootstrap path — an **out-of-band operator action that
  requires control of the Cloudflare deployment** (wrangler/D1 access),
  never an anonymously reachable endpoint — not recovering a permanent
  root secret.
  No other path mints tokens. Reusable bearer tokens get expiry,
  revocation, rate limiting, and idempotent request handling — not
  replay-proofing, which bearer schemes cannot provide.
- `DECIDE` token format (random 256-bit vs signed/structured), hash
  function, admin-token expiry/rotation, replay and rate controls, and the
  D1 token-table schema — precedes every Worker schema.

## 6. Wire formats

- `SETTLED` age v1 wire format kept **for sealing and file payloads**:
  bucket-root sealing to members, event-seed stanzas (§3.2), pkshare file
  payloads (Mode A X25519 stanzas + STREAM; Mode B scrypt stanza with a
  **canonical passphrase encoding**: `pkshare-b1.<fragment>` or
  `pkshare-b1.<fragment>.<password>`, where `<fragment>` is the 256-bit
  fragment secret as exactly 43 base64url characters — fixed length, and
  the alphabet excludes `.`, so boundaries are unambiguous — and
  `<password>` is NFC-normalized; printable, domain-separated, and typable
  into `age -d` as-is. Work factors are `DECIDE`, not settled — see §6b.
  A raw symmetric fragment key
  would not be a valid age file; the scrypt route keeps both modes
  CLI-decryptable and retires the PBKDF2/Argon2id question, scrypt being
  age-native and memory-hard).
  Identity `.wrap` blobs are **not** age files — they are pkvault's own
  AES-GCM format under the PRF-derived KEK (SPEC-IDENTITY). pklinks event
  envelopes are the hybrid construction of §3.2. ChaCha20-Poly1305 via
  `@noble/ciphers` (audited pure-JS) — WebCrypto lacks ChaCha; X25519 via
  WebCrypto where available, noble fallback per compat spike. Node impl in
  `apps/pkvault` is the reference and generates shared vectors.
- `DECIDE` `.pklinks` container framing (magic, version, log encoding) and
  the pkshare R2 object layout (single object vs chunk-set).
- `DECIDE` §6b Mode B scrypt work factors — held open until the spike
  measures browser scrypt throughput. Working proposals, not commitments:
  logN 12 passwordless (fragment is full-entropy; the KDF adds nothing),
  logN 18 with a password (age reference default). Two ceilings are
  separate decisions: the **wire-format maximum** writers may emit, and
  each **runtime's acceptance cap** for untrusted files (the age reference
  warns its own ≤ 22 default may be unsuitable there — the decrypt page,
  which handles attacker-supplied files by design, likely wants a lower
  cap than a CLI).

## 7. Canonicalization (pklinks)

- `SETTLED` Reject non-HTTP(S) and credentialed URLs. Lowercase scheme+host,
  strip fragment + `utm_*`/`fbclid`/`gclid`/`ref`, collapse trailing slash,
  sort query params. Original URL always inside ciphertext; captures are
  lossless, so canonicalization only tunes dedupe granularity.
- `DECIDE` exact tracking-param list v1 and whether it's frozen per
  `key_version` (changing it changes blind indexes for the same URL).

## 8. Enforcement invariants (pkshare)

- `SETTLED` Burn/count: one atomic conditional D1 update, object streams
  through the Worker via R2 binding — no presigned reads. Burn is consumed
  when the **authorization commits** (atomic update succeeds, response
  starts) — the Worker cannot prove receipt, so the guarantee is "one
  authorized download attempt". Range disabled for burn/counted objects.
  Senders always authenticated (§5); operator's D1 maps sender → object for
  abuse response.
- `SETTLED` Object lifecycle: `status ∈ {uploading, ready, expired, burned}`
  with `object_key`, `expires_at`, `uploader_token_id`, `completed_at` in
  D1. Download authorization additionally requires `status = 'ready' AND
  expires_at > now`. A cleanup job deletes expired objects from R2 and
  reconciles abandoned rows (R2 auto-aborts incomplete multipart uploads
  after 7 days; application records need their own reconciliation).
- Revocation of Mode A recipients follows §2.4's two-guarantee framing:
  reseal is forward-only; retroactive = re-encrypt under fresh file keys.

## Open compat-spike inputs (gate 2)
noble-ChaCha throughput target (~100 MB/s?), WebCrypto X25519 matrix (MV3
worker / Safari), passkey PRF in the reader PWA and extension pages incl.
Safari (WebAuthn's `PublicKeyCredential` is Window-only — it does not exist
in workers, and the write-only background worker never needs it), browser
scrypt throughput for Mode B, FSA persistent-handle behavior across restarts.
