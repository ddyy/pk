# pk suite core — spec skeleton (draft 0.1, 2026-07-17)

> **Status: research — parked.** pklinks and pkshare are not on the active
> roadmap; this spec is retained because the §2 group key-management
> protocol (`pkgroup`) and the envelope/token machinery are
> application-independent and inform future work. Nothing here is shipped.

The gate-1 document for pklinks and pkshare: no product M1 starts until every
`DECIDE` below is resolved. Settled items are marked `SETTLED` with their
rationale; this file is the single place those decisions live. Derivation
strings referenced here are registered in `../derivation-registry.md`.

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
  authentication). Bucket authority is a per-bucket **admin signing key**
  (Ed25519), generated at bucket genesis, secret half sealed to the admin
  identity. **The trust anchor is NOT the genesis op** — pinning the key
  from data the untrusted server serves is circular (an attacker mints a
  replacement genesis, self-signs, seals to the member's public
  recipient; the signature proves consistency with the supplied key, not
  that it's the right authority). Members receive an **authenticated
  bucket handle** `(bucket_id, admin_pubkey, genesis_hash)` through the
  invitation/provisioning channel — which is already out-of-band — and
  back it up outside server-controlled state; genesis self-signing then
  serves consistency, the handle serves trust.
  Signatures cover the **complete canonical operation**, not a
  hand-picked tuple: `Ed25519.Sign(admin_sk, len("pkgroup/bucketop-sig/v1")
  ‖ "pkgroup/bucketop-sig/v1" ‖ canonical_unsigned_bucket_op)` — the
  domain is **length-delimited, never raw-concatenated** (raw `domain ‖
  message` permits future prefix collisions like `v1` vs `v10`; the same
  rule applies to every signature domain, including the successor
  acceptance in §2.4d), and the canonical bytes are signed **directly**
  (Ed25519 takes arbitrary-length messages; no prehash, no prehash
  ambiguity). All structural hashes — `genesis_hash`,
  previous-op hash, sealed-root hash, ciphertext hashes — are
  **SHA-256 (32 bytes) over the exact canonical serialized bytes** of the
  referenced structure. The canonical form includes
  every semantic field — op type + version, `bucket_id`, `root_version`,
  `bucket_epoch`, `key_version`, previous-op hash, recipient-set
  commitment, sealed-root hash, sealed admin-key wraps, and admin-key
  transitions — so no unsigned semantics can be reauthored around a
  preserved signature. Negative test vectors: omitted, reordered, and
  substituted fields must all fail. Without the signature the hash chain
  provides only rollback detection after a locally pinned head.
  Encoding: random 32-byte Ed25519 **seed** (the seed, not an expanded
  implementation-specific secret) sealed to the admin identity; raw
  32-byte public key; 64-byte signature; explicit version/domain tags.
  Never derive Ed25519 material from the X25519 identity secret.
- `SETTLED` §2.3d Epoch semantics: `key_version` tracks crypto rotation
  only, so it misses recipient-set changes that don't rotate `k_index`
  (adding a member). A monotonic **`bucket_epoch` advances on every root
  or recipient-set change**, is included in event AAD, and is compared
  **in the same conditional D1 write that appends** — one statement, never
  read-then-insert. (D1 forwards every write to the primary, so the
  conditional append needs no session hint; reserve `first-primary` for
  any separate freshness-sensitive *reads*.) A stale-epoch extension must
  learn the current bucket-op chain before its appends land.
- `SETTLED` §2.3b-i Invitation ceremony — the trust anchor made
  operational (out-of-band alone does not imply authenticated; the only
  concrete provisioning flow was reader→extension paste, not
  admin→new-member):
  - **Artifact**: a versioned canonical encoding of the handle,
    `pkgroup-invite1.<base64url(canonical bytes)>` carrying `bucket_id`,
    `admin_pubkey`, `genesis_hash` (+ endpoint). Integrity-critical, not
    secret.
  - **Transport**: QR scanned device-to-device, file, or copy-paste. The
    stated authenticity assumption: security reduces to the channel the
    admin and member choose — in-person scan, or a channel they already
    mutually authenticate.
  - **Confirmation**: both devices display a short fingerprint derived
    from the **complete canonical invitation bytes** — version,
    `bucket_id`, `admin_pubkey`, `genesis_hash`, and the normalized
    endpoint — so confirmation authenticates everything the reader will
    trust, not a subset; the joining reader requires the user to confirm
    the match and **hard-refuses on mismatch**.
  - **Backup**: the accepted handle is stored inside the member's
    encrypted replica, so every `.pklinks` export carries it.
  - **New-device recovery**: the handle comes from the member's own
    replica/archive after unlock — never accepted raw from the server; a
    server-supplied handle is only usable when it matches the backed-up,
    confirmed one.
- `DECIDE` §2.3b root-distribution envelope framing, bucket-id
  size/format, fingerprint encoding (words vs base32, length), invite
  payload details, and new-device bootstrap ordering (fetch bucket-ops by
  bucket id, unseal, then replay). `pklinks/meta/v1` is withdrawn (never
  shipped).
- `SETTLED` §2.4 Rotation & revocation — two distinct guarantees, named:
  - **Forward revocation** (default, cheap): rotate the root, reseal to
    remaining members, re-derive keys, re-upload blind indexes under
    incremented `key_version`. The precise cutoff: **events encrypted at
    the new epoch are protected**. A capture made after rotation by a
    stale extension is old-epoch ciphertext (it lands in quarantine) and
    remains decryptable by a removed member who obtains it — the
    unavoidable price of lossless lag handling, stated rather than
    hidden. Old ciphertext remains readable to anyone who kept the old
    root or already copied ciphertext — rotation does NOT re-protect it.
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
  clears the quarantine row. Salvage is **one atomic, idempotent Worker
  operation** keyed by `(bucket_id, deviceId, seq)` — idempotency is
  per-bucket; `(deviceId, seq)` alone can collide across buckets — and
  verified under the bucket-scoped token: conditional insert
  of the current-epoch event and removal of the source quarantine row in
  a single transition — "append, then delete" as two steps could leave
  duplicates after a crash; a retry must yield the same live event
  without losing the source. Because re-encryption uses a fresh seed and
  randomized stanzas, **recomputing the envelope on retry would produce
  different bytes and trip the content binding below** — so the reader
  **durably persists the completed current-epoch envelope before first
  send and retries those exact bytes until acknowledged**; a
  lost-response test vector exercises this path. The salvage transition
  also writes a **durable salvage receipt** `(bucket_id, deviceId, seq,
  original_ciphertext_hash → live event id)` — the extension owns the
  original queue and never sees the reader's result, so when it retries
  the *original* old-epoch bytes, the Worker matches the recorded
  original hash and answers `salvaged: true` (an acknowledgment, not the
  conflict below). **Receipt lifetime**: receipts survive redaction and
  compaction of the live event they point to (a retry of a
  since-redacted event still gets the ack — pointing at a tombstone is
  fine; becoming a permanent hard conflict is not) and are retained as
  long as the anti-resurrection marker set, expiring only on explicit
  device retirement — an offline extension must never outlive its
  receipt. Idempotency is
  **content-bound**: an existing live `(bucket_id, deviceId, seq)` counts as success
  only if its canonical ciphertext hash matches; a different payload is a
  hard conflict, surfaced, never silently resolved. The quarantine delete is predicated
  on that exact live row existing — D1 batches are transactional, but a
  zero-row conditional insert does not itself fail, so the delete
  predicate carries the correctness. Quarantine is **bounded and scoped**:
  retention window, byte/count quotas, an accepted epoch range (only
  recently superseded epochs), scoping to the uploading token/device, and
  explicit failure UI in the extension when quota or range is exceeded —
  otherwise an old or compromised save token creates unbounded storage
  and salvage work. Bounded quarantine and "nothing is silently lost"
  are reconciled by making the extension the source of truth: **the
  extension retains its ciphertext until salvage acknowledgment** (the
  ack follows the atomic salvage op), and the loss guarantee is
  **deadline-bound** — visible expiry warnings in extension and reader as
  rows approach retention or epoch-range limits; expiry after warnings is
  visible, never silent. "Source of truth" is qualified precisely: the
  queue is `storage.local` with the `unlimitedStorage` permission
  (default quota is ~10 MB without it). With `unlimitedStorage` Chrome
  exempts the extension from quota, so "backpressure" is
  **application-level**: a soft byte/count ceiling measured via
  `getBytesInUse()`, warnings as it nears, refuse-new-saves (visibly) at
  the ceiling, and any failed write surfaces as a failed save — never a
  silent drop. Chrome **clears `storage.local` on uninstall**, so the
  retention guarantee ends at extension uninstall, and the docs say so. Saves keep working during rotation lag. Caveat
  stated: quarantined events are sealed to the old recipient set until
  salvaged (see §2.4's precise revocation cutoff).
- `SETTLED` §2.4c New-member history: membership means **"from now on"** by
  default — the root grants `k_index` (and thus blind-index computation
  over history) but not historical per-event seeds. Granting history is an
  explicit reader-driven operation represented as **versioned
  `envelope-rewrap` operations — a `bucket-op` subtype**, not a sixth
  payload event type: they are admin-signed via the same canonical-op
  signing (op type distinguishes them), ordered by the op chain, and each
  binds its target by event id **and target ciphertext hash** with a
  monotonic per-target overlay version. Deterministic "newest" rule:
  highest overlay version, ties broken by op-chain order. Interactions:
  redacting a target drops its overlays; compaction may materialize the
  newest overlay locally but archives preserve the op chain; exports
  include overlays. The log stays append-only — originals are never
  mutated; readers apply the newest overlay's stanza set + header MAC
  when unsealing. Payloads are never re-encrypted: a header-only pass,
  still O(n) over the bucket's events. `DECIDE`: batching granularity
  (one op per event vs one op covering many targets).
- `SETTLED` §2.4d Admin-key lifecycle (v1): **exactly one admin per
  bucket**. Authority transfers with **successor proof of possession**:
  the successor generates its own seed and signs an acceptance challenge
  (domain `pkgroup/admin-accept-sig/v1`, over a **canonical versioned
  encoding** — length-delimited fields, never raw concatenation,
  especially while bucket-id length is undecided — of `bucket_id`,
  outgoing pubkey, successor pubkey, chain-head hash); the outgoing admin
  then
  signs the transition op containing the successor public key, the
  acceptance proof, and the **successor-created** sealed wrap — without
  the proof, an outgoing admin could generate the successor key itself
  and retain authority after "transfer". After admin identity
  rotation, the admin key seed is resealed to the new identity in a
  bucket-op signed by the same admin key. Losing the sole admin identity
  is **permanent loss of bucket administration** — documented, not
  recovered: members retain read access and export; continuing requires
  creating a new bucket and migrating.

## 3. Event log (pklinks; pkshare reuses the envelope where it fits)

- `SETTLED` Everything is an encrypted event behind one storage-adapter
  interface: `capture`, `edit-meta`, `tombstone`, `redact`, `bucket-op`
  (whose subtypes include genesis, rotation, membership change, admin
  transfer, and `envelope-rewrap` — §2.4c).
  Backends: browser queue (durable until acknowledgment, bounded by
  uninstall/profile loss — §2.4b), portable `.pklinks` file (= versioned
  serialized log; import = replay), Cloudflare sync adapter.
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
  HLC encoding, and the **domain-length encoding for signature inputs** —
  fixed byte width + endianness vs canonical varint; one rule for every
  length-delimited field, exercised by the vectors). **Blocks M0**, not
  M1 — nonce and AAD construction are part of the crypto core's public
  API. Deterministic envelope test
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
  idempotent appends keyed by (`bucket_id`, `deviceId`, `seq`),
  tombstone/redact propagation with retention window, then hard delete
  (salvage receipts and anti-resurrection markers are exempt — §2.4b,
  §3.3).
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
