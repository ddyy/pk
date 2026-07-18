# pk file envelope v1

Status: implementation draft for `@pksuite/crypto` 0.1.0  
Wire identifier: `PKFILE1\n`  
Date: 2026-07-17

## 1. Scope

This document specifies a product-independent, seekable file envelope for
browser encryption, multipart upload, and browser or Node decryption. It does
not identify firms, requests, checklist items, storage providers, object keys,
or upload sessions.

The format provides:

- X25519 recipient identities encoded according to age v1.
- A fresh 128-bit file key sealed in a strict age v1 X25519 header.
- Encrypted filename, media type, and modification time.
- Independently authenticated chunks that can be retried or resumed.
- Authentication of version, file id, header, chunk index, chunk count, total
  plaintext size, configured chunk size, and actual chunk size.

It does not hide ciphertext size, chunk geometry, recipient count, or timing.
It does not authenticate who selected the recipient key. A malicious hosted
origin can substitute code or keys before encryption.

## 2. Primitive profile

- X25519, HKDF-SHA-256, HMAC-SHA-256, and ChaCha20-Poly1305 exactly as used by
  the age v1 X25519 recipient stanza.
- XChaCha20-Poly1305 for metadata and file chunks.
- SHA-256 for public header commitments.
- All integers are unsigned big-endian.
- Strings are UTF-8. Domain labels below are literal UTF-8 bytes.
- AEAD ciphertext is `ciphertext || 16-byte tag`.

Each envelope has a fresh random 16-byte age file key and 16-byte `file_id`.
Each metadata or chunk encryption has a fresh random 24-byte XChaCha nonce.
Randomness MUST come from the operating system CSPRNG.

## 3. Public header

```text
magic                    8 bytes   "PKFILE1\n"
header_body_length       u32
chunk_size               u32
plaintext_size           u64
chunk_count              u32
file_id                  16 bytes
age_header_length        u32
age_header               bytes
metadata_nonce           24 bytes
metadata_ciphertext_len  u32
metadata_ciphertext      bytes
```

`header_body_length` covers every field after itself. There are no trailing
header bytes. Implementations MUST reject lengths beyond their documented
limits before allocating.

`chunk_count = max(1, ceil(plaintext_size / chunk_size))`. An empty file has
one authenticated zero-length plaintext chunk. Every non-final chunk has
exactly `chunk_size` plaintext bytes. The final chunk has the remaining bytes.

The age header is a complete textual age v1 header ending in LF. V1 accepts
only native `X25519` stanzas. It contains no age payload: its sole purpose is
to authenticate and seal the 16-byte file key.

## 4. Encrypted metadata

Metadata plaintext is canonical UTF-8 JSON with exactly these keys in order:

```json
{"name":"client.pdf","mediaType":"application/pdf","lastModified":1784313600000}
```

`name` is a non-empty portable filename no longer than 4096 UTF-8 bytes, not a
path. It MUST contain only Unicode scalar values; MUST NOT contain control
characters, `/`, `\\`, or `:`;
MUST NOT be `.` or `..`; MUST NOT end in a space or period; and MUST NOT be a
case-insensitive Windows device basename (`CON`, `PRN`, `AUX`, `NUL`, `COM1`
through `COM9`, or `LPT1` through `LPT9`, with or without an extension).
Consumers MUST still join it beneath an explicitly chosen directory and must
not decode or reinterpret it as path syntax. `mediaType` is at most 255 bytes
of printable ASCII. `lastModified` is an integer from 0 through
9007199254740991 inclusive, or `null`.

“Canonical JSON” is defined here independently of any JSON library. The three
members occur exactly in the order shown, with no whitespace. Member names use
the literal ASCII bytes shown. String values are surrounded by `"`; `"` and
`\\` are escaped as `\\"` and `\\\\`; U+0008, U+0009, U+000A, U+000C, and
U+000D use `\\b`, `\\t`, `\\n`, `\\f`, and `\\r`; any other U+0000 through
U+001F uses lowercase `\\u00xx`; every other Unicode scalar value is emitted
directly as UTF-8. Lone UTF-16 surrogates are invalid. `lastModified` uses
unprefixed base-10 ASCII with no leading zeroes, or literal `null`.

```text
metadata_key = HKDF-SHA-256(
  ikm  = file_key,
  salt = file_id,
  info = "pksuite/file/metadata-key/v1",
  L    = 32
)

structural_prefix = chunk_size || plaintext_size || chunk_count || file_id
                 || age_header_length || age_header

metadata_aad = "pksuite/file/metadata/v1" || 0x00 || u32(1)
            || SHA-256("PKFILE1\n" || structural_prefix)

metadata_ciphertext = XChaCha20-Poly1305(
  key = metadata_key,
  nonce = metadata_nonce,
  aad = metadata_aad,
  plaintext = canonical_metadata
)
```

## 5. Chunks

Every stored chunk is:

```text
chunk_nonce       24 bytes
chunk_ciphertext  expected_plaintext_length + 16 bytes
```

For zero-based chunk index `i`:

```text
chunk_key = HKDF-SHA-256(
  ikm  = file_key,
  salt = file_id || u32(i),
  info = "pksuite/file/chunk-key/v1",
  L    = 32
)

header_commitment = SHA-256(complete_public_header)

chunk_aad = "pksuite/file/chunk/v1" || 0x00
         || u32(1)
         || file_id
         || header_commitment
         || u32(i)
         || u32(chunk_count)
         || u64(plaintext_size)
         || u32(chunk_size)
         || u32(expected_plaintext_length(i))
```

The chunk is encrypted with XChaCha20-Poly1305 using `chunk_key`, a fresh
random `chunk_nonce`, and `chunk_aad`.

Multipart retries MAY re-encrypt the same index. A retry MUST generate a fresh
24-byte nonce. Consequently, a restarted client does not need to persist nonce
state, and changing the local plaintext before a retry does not deterministically
reuse a nonce. A multipart implementation SHOULD reuse already-produced
ciphertext when available to avoid unnecessary work.

The receiver MUST know the index associated with each chunk and MUST reject a
wrong length or authentication failure. Completion succeeds only after every
index in `[0, chunk_count)` has authenticated. Missing chunks are truncation;
passing a chunk under another index is reordering; moving a chunk between
envelopes is substitution. All fail closed.

## 6. Parsing and limits

The 0.1.0 implementation accepts:

- Chunk sizes from 64 KiB through 16 MiB; default 1 MiB.
- Public headers no larger than 1 MiB.
- Embedded age headers no larger than 256 KiB.
- Metadata ciphertext no larger than 64 KiB.
- Plaintext sizes within JavaScript's safe integer range and no more than
  `2^32 - 1` chunks.

Readers MUST reject unknown magic/version, inconsistent geometry, non-canonical
age or metadata encoding, foreign age stanzas, trailing header bytes, and any
integer or length outside supported bounds.

## 7. Resume and storage contract

The envelope does not prescribe a storage API. A storage adapter records the
public header once and associates each ciphertext with its zero-based index.
Replacing an index atomically is safe because each encryption uses a fresh
XChaCha nonce. The adapter must not declare the object complete until every
index exists and the application has run the package finalization check.

Successful finalization or explicit disposal makes the state unusable and
best-effort overwrites its retained file key. Applications MUST explicitly
dispose abandoned states; JavaScript cannot guarantee that engine or AEAD
internal copies are erased.

Storage-specific identifiers and authorization capabilities are deliberately
outside the envelope and MUST NOT be added as authenticated fields in v1.

### 7.1 Single-file serialization

When the envelope is stored as one local file (e.g. `pkvault seal`), the
canonical layout is the header followed immediately by every chunk in index
order, with no framing between chunks and no trailing bytes:

```text
header || chunk_0 || chunk_1 || ... || chunk_{chunk_count-1}
```

Chunk boundaries are fully derivable from the header geometry (each stored
chunk is exactly `24 + expected_plaintext_length(i) + 16` bytes), so the
file remains seekable without an index. Readers MUST reject trailing bytes
after the final chunk. The RECOMMENDED file extension is `.pkfile`. This
serialization adds no cryptographic surface: it is the §3–§5 envelope,
concatenated.

## 8. Test requirements

Published vectors cover identity encoding, age-header sealing, header bytes,
metadata ciphertext, chunk ciphertexts, and AAD commitments. Implementations
must additionally reject:

- Wrong identities.
- Header or encrypted-metadata tampering.
- Truncated or extended chunks.
- Reordered chunks.
- Chunks substituted across indices or files.
- Missing chunks at finalization.
- Retry output that reuses the prior nonce.

Before a stable release, representative 50–100 MB PDF/image inputs must be
measured on supported iOS Safari and Android Chrome versions. Record duration,
configured chunk size, peak observable memory when available, browser/device,
and whether backgrounding or network interruption affected resume.
