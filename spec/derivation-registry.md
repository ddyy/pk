# Derivation-path registry

Every HKDF `info` string used anywhere in the pk suite is registered here
**before** it is used in code. Collisions between products are unrecoverable —
two different keys derived with the same `(IKM, salt, info)` are the same key.

## Rules

1. Register the string in this file in the same PR that introduces it.
2. Format: `<product>/<purpose>/v<N>`. Lowercase, slash-separated, always
   version-suffixed. (Planning docs previously sketched colon-separated
   strings like `pklinks:bucket:work:index`; the slash style below is the
   standard — it matches what pkvault already ships.)
3. Never reuse, repurpose, or retire-and-reassign a string. A change in
   meaning is a new version suffix.
4. Variable segments (bucket names, team ids) are not interpolated into the
   `info` string; they go in the HKDF salt or into a keyed sub-derivation, so
   the registry stays a closed, auditable list.
5. Strings owned by external specs (age) are listed for awareness and must
   never be used for pk-namespace derivations.

## Registered strings

### pkvault (shipped)

| `info` string | KDF | IKM | Salt | Output | Source |
|---|---|---|---|---|---|
| `pkvault/vek/v1` | HKDF-SHA256 | file key | fileId (12 bytes) | 32-byte vault encryption key | `apps/pkvault/src/format.js` |
| `pkvault/mac/v1` | HKDF-SHA256 | file key | fileId (12 bytes) | 32-byte MAC key | `apps/pkvault/src/format.js` |
| `pkvault/kek/prf/v1` | HKDF-SHA256 | passkey PRF output (32 bytes) | recipient pubkey (32 bytes) | 32-byte KEK wrapping the identity | `apps/pkvault/src/identity.js`, `packages/crypto/src/identity.js`, `SPEC-IDENTITY.md` |
| `pkvault/bridge/v1` | HKDF-SHA256 | ECDH(P-256) shared secret | bridge code (utf8) | 32-byte AES-256-GCM key for the unlock bridge | `apps/pkvault/src/bridge.js`, `web/index.html` |

### pkvault AAD / domain-separation labels (not HKDF, still reserved)

Constant strings used as AEAD associated data or framing prefixes. Reserved in
the same namespace so no future HKDF `info` string can collide with them.

| Label | Used as | Source |
|---|---|---|
| `pkvault/identity/v1` | AAD for identity-blob wraps (`"pkvault/identity/v1" \|\| 0x00 \|\| recipientPub \|\| type`) | `apps/pkvault/src/identity.js`, `packages/crypto/src/identity.js` |
| `pkvault/value/v1` | AAD for encrypted values (`label \|\| 0x00 \|\| fileId \|\| len \|\| name`) | `apps/pkvault/src/format.js` |

### age spec internal (reserved — never reuse)

Used inside the age implementations (`apps/pkvault/src/age.js` and
`packages/crypto/src/age.js`) exactly as the age v1 spec defines them. Not
pk-owned; never derive pk keys with these.

| `info` string | Defined by |
|---|---|
| `age-encryption.org/v1/X25519` | age v1 recipient stanza |
| `header` | age v1 header HMAC key |
| `payload` | age v1 payload key |

### pksuite file envelope (0.1.0)

Product-independent labels used by `@pksuite/crypto` and the `PKFILE1`
envelope in `spec/SPEC-FILE.md`.

| `info` string | KDF | IKM | Salt | Output | Source |
|---|---|---|---|---|---|
| `pksuite/file/metadata-key/v1` | HKDF-SHA256 | random 16-byte age file key | random 16-byte file id | 32-byte XChaCha20-Poly1305 metadata key | `packages/crypto/src/file.js` |
| `pksuite/file/chunk-key/v1` | HKDF-SHA256 | random 16-byte age file key | file id (16 bytes) `\|\|` chunk index (u32be) | 32-byte XChaCha20-Poly1305 key for one chunk index | `packages/crypto/src/file.js` |

AAD/domain labels reserved: `pksuite/file/metadata/v1` and
`pksuite/file/chunk/v1`. They bind the versioned structural header and each
chunk's geometry as specified in `SPEC-FILE.md`.

### pklinks (planned — reserve before M0 code)

To be finalized when `@pksuite/crypto` lands. Expected shape, per rule 4
(bucket name keys the sub-derivation, it does not enter `info`):

| `info` string | Purpose |
|---|---|
| `pklinks/index/v1` | per-bucket blind-index key `k_index` (from bucket root) |
| `pklinks/meta/v1` | **withdrawn, never shipped** — random public bucket ids obsolete HMAC name labels (SPEC-CORE §2.3b); per rule 3 the string is retired, not reassignable |
| `pklinks/data/v1` | per-event payload key — HKDF-SHA256(ikm = **random 16-byte event seed**, salt = empty, L = 32); never the bucket root (a root-derived payload key would give the write-only extension decrypt capability; SPEC-CORE §3.2) |

AAD/domain label reserved (not HKDF): `pklinks/event/v1` — the hybrid
event envelope (SPEC-CORE §3.2).

### pkgroup (planned — application-independent group protocol)

The group key-management protocol (SPEC-CORE §2) debuts in pkvault teams
but is application-independent, so its permanent labels live in their own
namespace rather than any one product's:

| Label | Used as |
|---|---|
| `pkgroup/bucketop-sig/v1` | Ed25519 signature domain for canonical bucket operations (SPEC-CORE §2.3c) |
| `pkgroup/admin-accept-sig/v1` | successor acceptance challenge in admin transfer (SPEC-CORE §2.4d) |
| `pkgroup-invite1` | invitation artifact prefix (SPEC-CORE §2.3b-i) |

### pkshare (planned)

pkshare reserves **no** HKDF path. File keys are random per object and
sealed to recipients via age; deriving them from a root would defeat
per-file sealing and revocation. (`pkshare/filekey/v1`, briefly reserved
here, is withdrawn — never shipped.)

### pknotes (planned)

Registered when pknotes is imported and migrates onto `@pksuite/crypto`.
