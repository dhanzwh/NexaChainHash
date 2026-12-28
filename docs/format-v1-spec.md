# NXC v1 Container Format Specification

**Status:** Alpha 0.05 normative design candidate  
**Document version:** 0.2.0  
**Stability:** NOT FROZEN. This is an implementation target for review, not an interoperability guarantee.

The terms MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, and MAY are normative. All integers are unsigned little-endian unless stated otherwise.

## 1. Scope and suite

NXC v1 proposes Argon2id for password KDF, HKDF-SHA-512 for key separation, XChaCha20-Poly1305 for authenticated encryption, and Zstandard as the first compression codec. LZMA2 is not enabled for v1 until its framing profile is specified.

The archive is a sequential stream: fixed header, zero or more DATA records, exactly one MANIFEST record, then exactly one FOOTER record. The manifest provides the authenticated index.

## 2. Identifiers and sizes

| Identifier | Value |
|---|---:|
| Major version | 1 |
| Minor version | 0 |
| Suite | 1: XChaCha20-Poly1305 + HKDF-SHA-512 |
| KDF | 1: Argon2id |
| Compression | 0: stored, 1: Zstandard |

Master key: 32 bytes. Salt: 16 bytes. Archive ID: 16 bytes. Object ID: 16 bytes. XChaCha nonce: 24 bytes. Poly1305 tag: 16 bytes.

Unknown mandatory identifiers MUST be rejected. Implementations MUST NOT guess algorithms or silently downgrade.

## 3. Fixed header

The header is exactly **140 bytes**. There are no extensions in v1.0.

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 8 | Magic | 4E 58 43 0D 0A 1A 0A 00 |
| 8 | 2 | Major | 1 |
| 10 | 2 | Minor | 0 |
| 12 | 4 | Header length | 140 |
| 16 | 4 | Flags | Zero |
| 20 | 2 | Suite ID | 1 |
| 22 | 2 | KDF ID | 1 |
| 24 | 4 | Argon2 memory KiB | Profile parameters |
| 28 | 4 | Argon2 passes | Profile parameters |
| 32 | 4 | Argon2 lanes | Profile parameters |
| 36 | 16 | Password salt | Fresh CSPRNG output |
| 52 | 16 | Archive ID | Fresh CSPRNG output |
| 68 | 24 | Wrap nonce | Fresh CSPRNG output |
| 92 | 32 | Wrapped master-key ciphertext | AEAD ciphertext |
| 124 | 16 | Wrapped master-key tag | Poly1305 tag |

The fixed header is 140 bytes. The earlier Alpha 0.01 draft's 136-byte estimate was an arithmetic error and MUST NOT be implemented.

### 3.1 Password and master-key wrapping

The writer generates a fresh uniformly random 32-byte master key and 16-byte salt using the OS CSPRNG. Password input is normalized with Unicode NFC and encoded as UTF-8. Invalid Unicode input MUST be rejected. The Unicode normalization version MUST be documented by implementations and pinned before format freeze.

Argon2id derives a 32-byte KEK. XChaCha20-Poly1305 wraps the master key:
- Key: KEK.
- Nonce: header bytes 68–91.
- Plaintext: 32-byte master key.
- AAD: exact header bytes 0–67.

The wrapped output is 32 ciphertext bytes followed by a 16-byte tag. A wrong password, modified authenticated header, or corrupted wrapped key MUST fail authentication. A generic error such as “Incorrect password or damaged archive” SHOULD be used.

## 4. KDF profile and resource limits

Initial balanced profile candidate:

| Parameter | Value |
|---|---:|
| Algorithm | Argon2id |
| Version | 0x13 |
| Memory | 262144 KiB |
| Passes | 3 |
| Lanes | 4 |
| Salt | 16 bytes |
| Output | 32 bytes |

These values remain candidates pending benchmarks. Readers MUST reject memory below 65536 KiB, passes below 2, lanes below 1 or above 16, and any parameter above local configured ceilings. All values and arithmetic MUST be validated before allocation or Argon2id execution. Readers MUST NOT silently reduce parameters. Writers MUST emit only profiles they support.

## 5. Key derivation

HKDF-SHA-512 derives independent 32-byte keys from the master key, using the 16-byte archive ID as HKDF salt. Exact ASCII info labels, without a terminating NUL:

- NXC-v1/data
- NXC-v1/manifest
- NXC-v1/footer

The KEK MUST NOT be reused directly for archive records.

## 6. Record framing

Each record has a 76-byte header followed by ciphertext and a 16-byte tag. There is no alignment or padding.

| Record-header offset | Size | Field |
|---:|---:|---|
| 0 | 1 | Type |
| 1 | 1 | Flags, zero |
| 2 | 2 | Reserved, zero |
| 4 | 8 | Sequence number |
| 12 | 16 | Object ID |
| 28 | 4 | Chunk index |
| 32 | 2 | Compression ID |
| 34 | 2 | Reserved, zero |
| 36 | 8 | Uncompressed length |
| 44 | 8 | Payload length |
| 52 | 24 | Nonce |

Ciphertext length equals payload length. AAD is the exact concatenation of header bytes 0–67 and the complete 76-byte record header. The nonce is therefore authenticated as stored and is also passed as the AEAD nonce.

### 6.1 Record types

| Type | Name | Key | Meaning |
|---:|---|---|---|
| 1 | DATA | data key | One independently compressed file chunk |
| 2 | MANIFEST | manifest key | Canonical encrypted manifest |
| 3 | FOOTER | footer key | Authenticated completion record |

Exactly one MANIFEST and one FOOTER MUST exist. MANIFEST MUST immediately precede FOOTER. DATA records MUST precede MANIFEST. No record may follow FOOTER. Unknown types MUST be rejected.

### 6.2 Sequence and DATA constraints

The first sequence number is zero. Every subsequent record increments by exactly one. Sequence numbers MUST NOT wrap.

For DATA records:
- Object ID is a nonzero 16-byte file ID.
- Chunk index starts at zero per file and is contiguous.
- Compression ID is 0 or 1.
- Uncompressed length is 1 to 16 MiB (16,777,216 bytes).
- Payload length MUST be between 1 and 17 MiB inclusive (17,825,792 bytes maximum), regardless of compression ID.
- For stored data (ID 0), payload length MUST equal uncompressed length.
- For Zstandard data (ID 1), the complete compressed frame MUST fit within the 17 MiB payload limit. If compression produces a larger frame, the writer MUST store the chunk uncompressed using compression ID 0.

For MANIFEST and FOOTER, object ID, chunk index, compression ID, and uncompressed length MUST all be zero. Payload length MUST be nonzero and within the metadata limit.

A writer SHOULD target 4 MiB chunks. The hard maximum uncompressed chunk length is 16 MiB. Empty files have no DATA records and an empty chunk list in the manifest.

## 7. Nonces and record limits

Every encrypted record MUST use a fresh 24-byte OS-CSPRNG nonce. Nonces MUST NOT be derived from timestamps, counters, filenames, or passwords. Nonce reuse under the same derived key is forbidden. RNG failure MUST abort archive creation.

The maximum number of records encrypted under any one derived key in an archive is 2^32. Writers MUST stop before exceeding this limit. A large nonce does not excuse a broken RNG or accidental key reuse.

## 8. Canonical manifest

MANIFEST plaintext is UTF-8 JSON in RFC 8785 JSON Canonicalization Scheme (JCS) form. Duplicate object keys, invalid UTF-8, non-canonical encoding, and unsupported schema versions MUST be rejected. JSON number ranges and canonical integer constraints remain subject to review in Alpha 0.02.

The top-level object has exactly:
- schema: integer 1.
- archive_id: lowercase hexadecimal encoding of the header's 16-byte archive ID.
- files: array sorted by ascending bytewise order of path UTF-8 encodings.

Because interoperable JSON numbers are not safe for the full unsigned 64-bit range, every 64-bit integer in the manifest and footer is encoded as a canonical base-10 string, not a JSON number. Such strings MUST contain no leading plus sign, no leading zero except the value 0, and no exponent or decimal point. Signed timestamp strings use an optional leading minus sign and the same canonical decimal rules. 32-bit values and schema identifiers remain JSON integers.

Each file entry has exactly:
- id: unique lowercase hexadecimal 16-byte nonzero object ID.
- path: normalized relative path.
- kind: file or directory.
- size: canonical decimal string representing unsigned 64-bit logical size; zero for directories.
- mtime_ns: nullable canonical decimal string representing signed 64-bit Unix timestamp in nanoseconds.
- mode: nullable portable permission-bit integer.
- chunks: array, empty for directories and empty files.

Each chunk descriptor has exactly:
- sequence: canonical decimal string representing the DATA record sequence number.
- index: JSON integer representing the chunk index.
- offset: canonical decimal string representing the absolute byte offset of the DATA record header from archive start.
- plain_length: canonical decimal string representing the uncompressed length.

Paths and file IDs MUST be unique. Every DATA record MUST be referenced exactly once. Chunk indices MUST be contiguous from zero. The sum of chunk plain lengths MUST equal the file size. Directories MUST have zero size and no chunks.

Manifest plaintext is limited to 64 MiB. Implementations MAY impose a lower configurable limit. Untrusted manifest values MUST NOT trigger unbounded allocation.

### 8.1 Path safety

Paths are relative to archive root, use forward slash separators, are valid Unicode normalized to NFC, and are UTF-8 encoded. Paths MUST NOT be empty, absolute, drive-prefixed, contain backslash, NUL, control characters, empty components, dot components, or dot-dot components. Paths MUST NOT end in slash or resolve outside the extraction root.

Writers MUST reject duplicates after NFC normalization and target-platform collision checks. Readers MUST reject traversal and collisions, never silently overwrite. Symlinks, hard links, alternate data streams, sparse files, and special device files are unsupported in v1.0.

## 9. Compression and decompression

Compression occurs independently per DATA chunk before encryption. ID 0 means stored. ID 1 means one standard Zstandard frame conforming to RFC 8878, subject to the NXC profile below. LZMA2 is deferred and MUST NOT be emitted in v1.0 until a precise framing/profile is added.

### 9.1 NXC Zstandard frame profile

A DATA payload with compression ID 1 MUST contain exactly one ordinary Zstandard frame. The following rules apply:

- The frame content-size field MUST be present and MUST equal the DATA record's declared uncompressed length.
- The frame MUST NOT reference a dictionary. Its dictionary ID MUST be zero, and no external or embedded dictionary may be required for decoding.
- The frame checksum flag MUST be zero. NXC relies on the enclosing XChaCha20-Poly1305 authentication tag for payload integrity.
- The frame window size MUST NOT exceed 16 MiB. This limit applies even when the declared content size is smaller.
- Skippable frames, concatenated frames, trailing bytes, and any bytes after the single frame are forbidden.
- Reserved or invalid frame-header values MUST be rejected. A decoder MUST reject malformed or unsupported frame features rather than attempting recovery.
- Writers MAY choose any Zstandard compression level or compliant encoder strategy. Encoder settings do not change the required frame profile.
- If a compliant frame cannot be produced within the 17 MiB DATA payload limit, the writer MUST use stored mode (compression ID 0).

The decoder MUST parse and validate the frame header before allocating window-dependent resources. It MUST enforce the 16 MiB window ceiling and the DATA record's declared output length. It MUST consume the entire payload as exactly one frame and produce exactly the declared number of bytes.

### 9.2 Decompression safety

Decoders MUST enforce declared output length, configurable file/archive extraction budgets, and codec memory limits. Codec size hints MUST NOT authorize unbounded allocation. DATA authentication MUST succeed before any decompression begins.

## 10. Footer and completion

FOOTER plaintext is canonical JCS JSON with exactly:
- schema: integer 1.
- data_record_count: canonical decimal string representing an unsigned 64-bit count.
- manifest_sequence: canonical decimal string representing the sequence number.
- manifest_offset: canonical decimal string representing the absolute offset of the MANIFEST record header.
- total_record_count: canonical decimal string representing the total count including MANIFEST and FOOTER.

FOOTER is encrypted with the footer key and authenticated using record AAD. A reader accepts an archive as complete only after authenticating FOOTER, confirming it is the final record, and confirming all counts, sequence numbers, and offsets match records parsed. Missing/truncated footer, invalid tag, inconsistent counts, or trailing bytes make the archive incomplete or invalid.

## 11. Streaming, recovery, and extraction

Writers MUST write to a temporary file in the destination directory, write the footer last, flush data, then atomically rename the completed temporary file where supported. Writers SHOULD request durable synchronization of file contents and directory metadata where supported.

Interrupted temporary archives are incomplete. Optional salvage tooling may inspect them read-only, but salvaged content MUST be marked unverified until record authentication and manifest/footer validation succeed.

Readers MUST authenticate MANIFEST before trusting offsets. Each DATA record MUST authenticate before decompression. Extraction SHOULD use temporary destination files and publish a file only after all its chunks authenticate and reconstruct. Existing files MUST NOT be overwritten without an explicit user-selected policy.

## 12. Parser limits

Implementations MUST use checked arithmetic for offsets, lengths, counts, and additions. They MUST enforce:
- Header length exactly 140 bytes.
- Record header exactly 76 bytes.
- DATA plaintext chunk at most 16 MiB.
- DATA ciphertext payload at most 17 MiB.
- MANIFEST plaintext at most 64 MiB.
- FOOTER plaintext at most 1 MiB.
- At most 2^32 records per derived key.
- KDF resource ceilings before Argon2id.
- Configurable archive size, file count, path length, extraction size, and decompression memory limits.

Reject arithmetic overflow, out-of-file or overlapping record ranges, invalid offsets, non-contiguous sequences, duplicate references, and trailing bytes.

## 13. Security and compatibility

No plaintext may be consumed before successful AEAD authentication. MANIFEST must authenticate before offsets are trusted. Unknown suite/KDF/mandatory feature identifiers fail closed. No fast password verifier is stored. Password changes rewrap the master key and require a crash-safe header replacement strategy; in-place mutation is not defined in v1.0.

No implementation may claim NXC is unbreakable, government-proof, or immune to all attacks. This document defines no optional extension mechanism. Future major versions must not be guessed or interpreted using v1.0 semantics.

## 14. Alpha 0.02 review blockers

1. Independently review every header offset and byte count.
2. Confirm JCS and define exact JSON integer constraints.
3. Define exact Zstandard frame constraints and decoder window limits. **Addressed in Alpha 0.05; requires implementation-level conformance testing.**
4. Decide whether JSON metadata is acceptable for large archives and constrained devices.
5. Pin Unicode normalization version and portable path collision behavior.
6. Specify platform-safe atomic replacement and crash durability.
7. Create byte-level positive and negative test vectors, including exact AAD.
8. Independently review nonce and record-count limits.
9. Define stronger cross-checks between footer, manifest, and scanned records if needed.
10. Review the security of the complete construction before freezing.

Until these items are resolved and test vectors exist, this remains an Alpha 0.02 candidate, not a frozen standard.
