# NXC v1 Container Format Specification

**Status:** Alpha 0.08 normative design candidate  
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

The writer generates a fresh uniformly random 32-byte master key and 16-byte salt using the OS CSPRNG. Password input is normalized with Unicode NFC using the Unicode 15.1.0 normalization data and then encoded as UTF-8. Invalid Unicode scalar input MUST be rejected. Implementations MUST use the pinned normalization data for NXC v1.0, regardless of the host operating system's Unicode library version.

Argon2id derives a 32-byte KEK. XChaCha20-Poly1305 wraps the master key:
- Key: KEK.
- Nonce: header bytes 68–91.
- Plaintext: 32-byte master key.
- AAD: exact header bytes 0–67.

The wrapped output is 32 ciphertext bytes followed by a 16-byte tag. A wrong password, modified authenticated header, or corrupted wrapped key MUST fail authentication. A generic error such as “Incorrect password or damaged archive” SHOULD be used.

### 3.2 Password rotation and mutable password-envelope fields

Header offsets 24–51 (Argon2id memory, passes, lanes, and password salt) and 68–139 (wrap nonce and wrapped master-key ciphertext/tag) form the **mutable password envelope**. Format version, header length, flags, suite/KDF identifiers, and archive ID are immutable for an existing archive. Password rotation MUST preserve the archive ID and exact 32-byte master key.

A password-rotation operation MUST:
1. Acquire an exclusive cooperative lock on the source archive and retain a stable open handle. If the implementation cannot prevent concurrent writers or detect source replacement/modification, it MUST refuse in-place rotation.
2. Validate the old header and KDF parameters against local resource ceilings before running Argon2id. Derive the old KEK and authenticate/unwrap the master key. Authentication failure MUST abort without modifying the source.
3. Authenticate and structurally validate the complete source archive, including every DATA, MANIFEST, and FOOTER record, manifest-to-record cross-reference, footer counts/offsets, and final EOF. A truncated or damaged source MUST NOT be republished under a new password.
4. Normalize the new password using Unicode 15.1.0 NFC and UTF-8 rules. Generate a fresh 16-byte salt and 24-byte wrap nonce with the OS CSPRNG. Select supported KDF parameters within reader limits.
5. Derive a new KEK and wrap the exact same master key. Construct a new 140-byte header, preserving immutable fields and archive ID while replacing mutable password-envelope fields. Authenticate the new wrapped key by unwrapping it again with the new KEK before publication.
6. Create a uniquely named temporary file in the source archive's directory using exclusive creation, restrictive permissions, and no symlink following. Write the new 140-byte header, then copy every byte from source offset 140 through EOF without cryptographic re-encryption or modification.
7. Verify the temporary record stream is byte-for-byte identical to the source record stream and validate the temporary archive in full using the new password. Preserve security-relevant filesystem permissions/ACLs where supported; if they cannot be preserved safely, refuse in-place replacement.
8. Flush temporary-file contents and required metadata to stable storage using the platform's documented file-sync primitive. Only then attempt atomic replacement of the source pathname by the temporary file on the same filesystem.
9. Where supported, sync the containing directory after replacement. If replacement succeeds but directory sync fails, report that the new archive is published but crash durability is uncertain; do not attempt unsafe rollback.

Password rotation MUST NOT rewrite, decrypt-and-re-encrypt, recompress, reorder, or otherwise alter any record byte after the 140-byte header. This is a full physical copy of the encrypted record stream, so temporary free space approximately equal to the archive size is required.

If the platform cannot provide atomic same-filesystem replacement with the required safety semantics, in-place rotation MUST fail without changing the source. An explicit alternate-output operation MAY be offered: it MUST create a new destination without overwriting an existing file, fully validate and sync it, and leave the original untouched. It MUST NOT silently fall back to a non-atomic overwrite.

Temporary files MUST never be automatically promoted during startup or recovery. An interrupted operation before replacement leaves the original authoritative; an abandoned temporary file is uncommitted and may only be removed after safe identity/type checks. A crash during/after atomic replacement may leave either the old or new pathname binding depending on filesystem durability, but either published archive MUST remain independently valid. A post-replacement durability error MUST be reported distinctly from a pre-publication failure.

The operation MUST hold the source lock through final source-identity/change checks and replacement. Implementations MUST detect source size or identity changes and MUST abort before replacement if the locked source no longer matches the validated input. Advisory locks coordinate cooperating processes only; they do not defend against privileged processes or filesystems that ignore the locking contract.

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

Ciphertext length equals payload length. Record AAD is the concatenation of fixed-header bytes 0–23, fixed-header bytes 52–67 (archive ID), and the complete 76-byte record header. Password-specific KDF parameters and salt (bytes 24–51), wrap nonce, and wrapped-key material (bytes 68–139) are excluded so password rotation can replace the password envelope without invalidating records. The archive ID and all record framing fields remain authenticated. The record nonce is authenticated as stored and is also passed as the AEAD nonce.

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

MANIFEST plaintext is UTF-8 JSON in RFC 8785 JSON Canonicalization Scheme (JCS) form. Duplicate object keys, invalid UTF-8, non-canonical encoding, and unsupported schema versions MUST be rejected. The complete schema and numeric constraints below are normative for this candidate.

The top-level object has exactly:
- schema: integer 1.
- archive_id: lowercase hexadecimal encoding of the header's 16-byte archive ID.
- files: array sorted by ascending bytewise order of path UTF-8 encodings.

Because interoperable JSON numbers are not safe for the full unsigned 64-bit range, every 64-bit integer in the manifest and footer is encoded as a canonical base-10 string, not a JSON number. Unsigned decimal strings MUST match `0|[1-9][0-9]*` and MUST parse within 0 to 2^64−1. Signed decimal strings MUST match `0|-?[1-9][0-9]*` and MUST parse within −2^63 to 2^63−1. A negative zero representation is forbidden. Exponents, decimal points, plus signs, whitespace, and leading zeroes are forbidden. JSON integer fields MUST be integral JSON numbers within the interoperable safe-integer range −(2^53−1) through +(2^53−1), with each field further restricted below.

Each file entry has exactly:
- id: unique lowercase hexadecimal 16-byte nonzero object ID.
- path: normalized relative path.
- kind: file or directory.
- size: canonical decimal string representing unsigned 64-bit logical size; zero for directories.
- mtime_ns: nullable canonical decimal string representing signed 64-bit Unix timestamp in nanoseconds.
- mode: nullable JSON integer in the inclusive range 0 through 4095 (octal 07777), representing portable permission and special mode bits.
- chunks: array, empty for directories and empty files.

Each chunk descriptor has exactly:
- sequence: canonical decimal string representing the DATA record sequence number.
- index: JSON integer in the inclusive range 0 through 4,294,967,295, representing the chunk index.
- offset: canonical decimal string representing the absolute byte offset of the DATA record header from archive start.
- plain_length: canonical decimal string representing the uncompressed length.

Paths and file IDs MUST be unique. Every DATA record MUST be referenced exactly once. Chunk indices MUST be contiguous from zero. The sum of chunk plain lengths MUST equal the file size. Directories MUST have zero size and no chunks.

Manifest plaintext is limited to 64 MiB. Implementations MAY impose lower configurable limits for manifest bytes, file count, chunk count, path length, and aggregate decoded metadata. Limits MUST be checked while parsing, before allocating arrays or strings based on untrusted declared counts. The parser MUST NOT preallocate from a count until that count has been validated against the configured limit and the remaining input length.

### 8.2 Exact schema and numeric validation

The MANIFEST top-level value MUST be a JSON object containing exactly `schema`, `archive_id`, and `files`. `schema` MUST be the JSON integer `1`. `archive_id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST equal the header archive ID. `files` MUST be an array.

Each file object MUST contain exactly `id`, `path`, `kind`, `size`, `mtime_ns`, `mode`, and `chunks`. `id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST NOT encode an all-zero object ID. `path` MUST be a non-empty string satisfying Section 8.1. `kind` MUST be exactly `file` or `directory`. `size` MUST be a canonical unsigned 64-bit decimal string. `mtime_ns` MUST be either JSON null or a canonical signed 64-bit decimal string. `mode` MUST be either JSON null or an integer from 0 through 4095 inclusive. `chunks` MUST be an array.

Each chunk object MUST contain exactly `sequence`, `index`, `offset`, and `plain_length`. `sequence` and `offset` MUST be canonical unsigned 64-bit decimal strings. `index` MUST be an integer from 0 through 4,294,967,295 inclusive. `plain_length` MUST be a canonical unsigned decimal string from 1 through 16,777,216 inclusive.

Unknown keys MUST be rejected in v1.0. Missing keys, wrong JSON types, null values where not explicitly allowed, out-of-range values, and duplicate keys MUST be rejected. Booleans MUST NOT be accepted as integers. Parsers MUST distinguish JSON booleans from JSON numbers even in languages where the runtime type system aliases them.

The `files` array MUST be strictly sorted by the unsigned bytewise lexicographic order of each path's UTF-8 encoding. Equal or descending adjacent path encodings MUST be rejected. File IDs MUST be unique. Paths MUST be unique after NFC normalization and the collision checks in Section 8.1.

For a directory, `size` MUST be `0` and `chunks` MUST be empty. For a file, chunk indices MUST start at zero and increase by exactly one. The sum of `plain_length` values MUST be computed with checked arithmetic and MUST equal `size`. An empty file MUST have size `0` and no chunks; a non-empty file MUST have at least one chunk. Each chunk sequence MUST identify one DATA record, and each DATA record MUST be referenced exactly once. The sequence and offset in each descriptor MUST match the scanned record's authenticated framing. A descriptor MUST NOT be accepted solely because its manifest fields are internally consistent.

The FOOTER object MUST contain exactly the fields and types defined in Section 10. `schema` MUST be the JSON integer `1`. Its decimal-string fields MUST obey the unsigned 64-bit rules above. `data_record_count` MUST equal the number of DATA records. `manifest_sequence` MUST equal `data_record_count`. `total_record_count` MUST equal `data_record_count + 2`, using checked arithmetic. `manifest_offset` MUST equal the actual absolute offset of the MANIFEST record header. The FOOTER record sequence MUST equal `data_record_count + 1`.

JCS canonicalization MUST be checked against the original plaintext bytes. Parsing and then reserializing to a different canonical representation MUST NOT be treated as proof that the original input was canonical.

### 8.1 Portable path and filename policy

NXC v1.0 uses a deliberately conservative path policy so an archive has the same path identity on Windows, Linux, macOS, and Android filesystems.

#### Unicode normalization and encoding

- The Unicode data version for normalization and case folding is **Unicode 15.1.0**.
- Every path MUST be a valid Unicode scalar-value string, normalized to NFC using Unicode 15.1.0 data, then encoded as UTF-8.
- A reader MUST reject a path that is not already NFC under the pinned version. It MUST NOT silently rewrite an authenticated path during extraction.
- Implementations MUST NOT delegate format identity to the host operating system's current normalization behavior or Unicode library version.
- Case-insensitive collision detection MUST use Unicode 15.1.0 Default Full Case Folding, followed by NFC normalization. Locale-sensitive casing MUST NOT be used.

#### Components and forbidden names

Paths are relative to the archive root and use `/` as the only separator. Each component MUST be non-empty and MUST NOT be `.` or `..`. Paths MUST NOT be empty, absolute, drive-prefixed, begin or end with `/`, contain a backslash, contain a colon, contain NUL, or contain any Unicode C0/C1 control character (General Category Cc).

For portable Windows compatibility, each component MUST NOT contain any of these ASCII characters: `< > : " / \\ | ? *`. A component MUST NOT end in an ASCII space or period. The following device names are reserved case-insensitively and MUST be rejected, including when followed by an extension: `CON`, `PRN`, `AUX`, `NUL`, `CONIN# NXC v1 Container Format Specification

**Status:** Alpha 0.07 normative design candidate  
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

The writer generates a fresh uniformly random 32-byte master key and 16-byte salt using the OS CSPRNG. Password input is normalized with Unicode NFC using the Unicode 15.1.0 normalization data and then encoded as UTF-8. Invalid Unicode scalar input MUST be rejected. Implementations MUST use the pinned normalization data for NXC v1.0, regardless of the host operating system's Unicode library version.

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

MANIFEST plaintext is UTF-8 JSON in RFC 8785 JSON Canonicalization Scheme (JCS) form. Duplicate object keys, invalid UTF-8, non-canonical encoding, and unsupported schema versions MUST be rejected. The complete schema and numeric constraints below are normative for this candidate.

The top-level object has exactly:
- schema: integer 1.
- archive_id: lowercase hexadecimal encoding of the header's 16-byte archive ID.
- files: array sorted by ascending bytewise order of path UTF-8 encodings.

Because interoperable JSON numbers are not safe for the full unsigned 64-bit range, every 64-bit integer in the manifest and footer is encoded as a canonical base-10 string, not a JSON number. Unsigned decimal strings MUST match `0|[1-9][0-9]*` and MUST parse within 0 to 2^64−1. Signed decimal strings MUST match `0|-?[1-9][0-9]*` and MUST parse within −2^63 to 2^63−1. A negative zero representation is forbidden. Exponents, decimal points, plus signs, whitespace, and leading zeroes are forbidden. JSON integer fields MUST be integral JSON numbers within the interoperable safe-integer range −(2^53−1) through +(2^53−1), with each field further restricted below.

Each file entry has exactly:
- id: unique lowercase hexadecimal 16-byte nonzero object ID.
- path: normalized relative path.
- kind: file or directory.
- size: canonical decimal string representing unsigned 64-bit logical size; zero for directories.
- mtime_ns: nullable canonical decimal string representing signed 64-bit Unix timestamp in nanoseconds.
- mode: nullable JSON integer in the inclusive range 0 through 4095 (octal 07777), representing portable permission and special mode bits.
- chunks: array, empty for directories and empty files.

Each chunk descriptor has exactly:
- sequence: canonical decimal string representing the DATA record sequence number.
- index: JSON integer in the inclusive range 0 through 4,294,967,295, representing the chunk index.
- offset: canonical decimal string representing the absolute byte offset of the DATA record header from archive start.
- plain_length: canonical decimal string representing the uncompressed length.

Paths and file IDs MUST be unique. Every DATA record MUST be referenced exactly once. Chunk indices MUST be contiguous from zero. The sum of chunk plain lengths MUST equal the file size. Directories MUST have zero size and no chunks.

Manifest plaintext is limited to 64 MiB. Implementations MAY impose lower configurable limits for manifest bytes, file count, chunk count, path length, and aggregate decoded metadata. Limits MUST be checked while parsing, before allocating arrays or strings based on untrusted declared counts. The parser MUST NOT preallocate from a count until that count has been validated against the configured limit and the remaining input length.

### 8.2 Exact schema and numeric validation

The MANIFEST top-level value MUST be a JSON object containing exactly `schema`, `archive_id`, and `files`. `schema` MUST be the JSON integer `1`. `archive_id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST equal the header archive ID. `files` MUST be an array.

Each file object MUST contain exactly `id`, `path`, `kind`, `size`, `mtime_ns`, `mode`, and `chunks`. `id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST NOT encode an all-zero object ID. `path` MUST be a non-empty string satisfying Section 8.1. `kind` MUST be exactly `file` or `directory`. `size` MUST be a canonical unsigned 64-bit decimal string. `mtime_ns` MUST be either JSON null or a canonical signed 64-bit decimal string. `mode` MUST be either JSON null or an integer from 0 through 4095 inclusive. `chunks` MUST be an array.

Each chunk object MUST contain exactly `sequence`, `index`, `offset`, and `plain_length`. `sequence` and `offset` MUST be canonical unsigned 64-bit decimal strings. `index` MUST be an integer from 0 through 4,294,967,295 inclusive. `plain_length` MUST be a canonical unsigned decimal string from 1 through 16,777,216 inclusive.

Unknown keys MUST be rejected in v1.0. Missing keys, wrong JSON types, null values where not explicitly allowed, out-of-range values, and duplicate keys MUST be rejected. Booleans MUST NOT be accepted as integers. Parsers MUST distinguish JSON booleans from JSON numbers even in languages where the runtime type system aliases them.

The `files` array MUST be strictly sorted by the unsigned bytewise lexicographic order of each path's UTF-8 encoding. Equal or descending adjacent path encodings MUST be rejected. File IDs MUST be unique. Paths MUST be unique after NFC normalization and the collision checks in Section 8.1.

For a directory, `size` MUST be `0` and `chunks` MUST be empty. For a file, chunk indices MUST start at zero and increase by exactly one. The sum of `plain_length` values MUST be computed with checked arithmetic and MUST equal `size`. An empty file MUST have size `0` and no chunks; a non-empty file MUST have at least one chunk. Each chunk sequence MUST identify one DATA record, and each DATA record MUST be referenced exactly once. The sequence and offset in each descriptor MUST match the scanned record's authenticated framing. A descriptor MUST NOT be accepted solely because its manifest fields are internally consistent.

The FOOTER object MUST contain exactly the fields and types defined in Section 10. `schema` MUST be the JSON integer `1`. Its decimal-string fields MUST obey the unsigned 64-bit rules above. `data_record_count` MUST equal the number of DATA records. `manifest_sequence` MUST equal `data_record_count`. `total_record_count` MUST equal `data_record_count + 2`, using checked arithmetic. `manifest_offset` MUST equal the actual absolute offset of the MANIFEST record header. The FOOTER record sequence MUST equal `data_record_count + 1`.

JCS canonicalization MUST be checked against the original plaintext bytes. Parsing and then reserializing to a different canonical representation MUST NOT be treated as proof that the original input was canonical.

, `CONOUT# NXC v1 Container Format Specification

**Status:** Alpha 0.07 normative design candidate  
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

The writer generates a fresh uniformly random 32-byte master key and 16-byte salt using the OS CSPRNG. Password input is normalized with Unicode NFC using the Unicode 15.1.0 normalization data and then encoded as UTF-8. Invalid Unicode scalar input MUST be rejected. Implementations MUST use the pinned normalization data for NXC v1.0, regardless of the host operating system's Unicode library version.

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

MANIFEST plaintext is UTF-8 JSON in RFC 8785 JSON Canonicalization Scheme (JCS) form. Duplicate object keys, invalid UTF-8, non-canonical encoding, and unsupported schema versions MUST be rejected. The complete schema and numeric constraints below are normative for this candidate.

The top-level object has exactly:
- schema: integer 1.
- archive_id: lowercase hexadecimal encoding of the header's 16-byte archive ID.
- files: array sorted by ascending bytewise order of path UTF-8 encodings.

Because interoperable JSON numbers are not safe for the full unsigned 64-bit range, every 64-bit integer in the manifest and footer is encoded as a canonical base-10 string, not a JSON number. Unsigned decimal strings MUST match `0|[1-9][0-9]*` and MUST parse within 0 to 2^64−1. Signed decimal strings MUST match `0|-?[1-9][0-9]*` and MUST parse within −2^63 to 2^63−1. A negative zero representation is forbidden. Exponents, decimal points, plus signs, whitespace, and leading zeroes are forbidden. JSON integer fields MUST be integral JSON numbers within the interoperable safe-integer range −(2^53−1) through +(2^53−1), with each field further restricted below.

Each file entry has exactly:
- id: unique lowercase hexadecimal 16-byte nonzero object ID.
- path: normalized relative path.
- kind: file or directory.
- size: canonical decimal string representing unsigned 64-bit logical size; zero for directories.
- mtime_ns: nullable canonical decimal string representing signed 64-bit Unix timestamp in nanoseconds.
- mode: nullable JSON integer in the inclusive range 0 through 4095 (octal 07777), representing portable permission and special mode bits.
- chunks: array, empty for directories and empty files.

Each chunk descriptor has exactly:
- sequence: canonical decimal string representing the DATA record sequence number.
- index: JSON integer in the inclusive range 0 through 4,294,967,295, representing the chunk index.
- offset: canonical decimal string representing the absolute byte offset of the DATA record header from archive start.
- plain_length: canonical decimal string representing the uncompressed length.

Paths and file IDs MUST be unique. Every DATA record MUST be referenced exactly once. Chunk indices MUST be contiguous from zero. The sum of chunk plain lengths MUST equal the file size. Directories MUST have zero size and no chunks.

Manifest plaintext is limited to 64 MiB. Implementations MAY impose lower configurable limits for manifest bytes, file count, chunk count, path length, and aggregate decoded metadata. Limits MUST be checked while parsing, before allocating arrays or strings based on untrusted declared counts. The parser MUST NOT preallocate from a count until that count has been validated against the configured limit and the remaining input length.

### 8.2 Exact schema and numeric validation

The MANIFEST top-level value MUST be a JSON object containing exactly `schema`, `archive_id`, and `files`. `schema` MUST be the JSON integer `1`. `archive_id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST equal the header archive ID. `files` MUST be an array.

Each file object MUST contain exactly `id`, `path`, `kind`, `size`, `mtime_ns`, `mode`, and `chunks`. `id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST NOT encode an all-zero object ID. `path` MUST be a non-empty string satisfying Section 8.1. `kind` MUST be exactly `file` or `directory`. `size` MUST be a canonical unsigned 64-bit decimal string. `mtime_ns` MUST be either JSON null or a canonical signed 64-bit decimal string. `mode` MUST be either JSON null or an integer from 0 through 4095 inclusive. `chunks` MUST be an array.

Each chunk object MUST contain exactly `sequence`, `index`, `offset`, and `plain_length`. `sequence` and `offset` MUST be canonical unsigned 64-bit decimal strings. `index` MUST be an integer from 0 through 4,294,967,295 inclusive. `plain_length` MUST be a canonical unsigned decimal string from 1 through 16,777,216 inclusive.

Unknown keys MUST be rejected in v1.0. Missing keys, wrong JSON types, null values where not explicitly allowed, out-of-range values, and duplicate keys MUST be rejected. Booleans MUST NOT be accepted as integers. Parsers MUST distinguish JSON booleans from JSON numbers even in languages where the runtime type system aliases them.

The `files` array MUST be strictly sorted by the unsigned bytewise lexicographic order of each path's UTF-8 encoding. Equal or descending adjacent path encodings MUST be rejected. File IDs MUST be unique. Paths MUST be unique after NFC normalization and the collision checks in Section 8.1.

For a directory, `size` MUST be `0` and `chunks` MUST be empty. For a file, chunk indices MUST start at zero and increase by exactly one. The sum of `plain_length` values MUST be computed with checked arithmetic and MUST equal `size`. An empty file MUST have size `0` and no chunks; a non-empty file MUST have at least one chunk. Each chunk sequence MUST identify one DATA record, and each DATA record MUST be referenced exactly once. The sequence and offset in each descriptor MUST match the scanned record's authenticated framing. A descriptor MUST NOT be accepted solely because its manifest fields are internally consistent.

The FOOTER object MUST contain exactly the fields and types defined in Section 10. `schema` MUST be the JSON integer `1`. Its decimal-string fields MUST obey the unsigned 64-bit rules above. `data_record_count` MUST equal the number of DATA records. `manifest_sequence` MUST equal `data_record_count`. `total_record_count` MUST equal `data_record_count + 2`, using checked arithmetic. `manifest_offset` MUST equal the actual absolute offset of the MANIFEST record header. The FOOTER record sequence MUST equal `data_record_count + 1`.

JCS canonicalization MUST be checked against the original plaintext bytes. Parsing and then reserializing to a different canonical representation MUST NOT be treated as proof that the original input was canonical.

, `CLOCK# NXC v1 Container Format Specification

**Status:** Alpha 0.07 normative design candidate  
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

The writer generates a fresh uniformly random 32-byte master key and 16-byte salt using the OS CSPRNG. Password input is normalized with Unicode NFC using the Unicode 15.1.0 normalization data and then encoded as UTF-8. Invalid Unicode scalar input MUST be rejected. Implementations MUST use the pinned normalization data for NXC v1.0, regardless of the host operating system's Unicode library version.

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

MANIFEST plaintext is UTF-8 JSON in RFC 8785 JSON Canonicalization Scheme (JCS) form. Duplicate object keys, invalid UTF-8, non-canonical encoding, and unsupported schema versions MUST be rejected. The complete schema and numeric constraints below are normative for this candidate.

The top-level object has exactly:
- schema: integer 1.
- archive_id: lowercase hexadecimal encoding of the header's 16-byte archive ID.
- files: array sorted by ascending bytewise order of path UTF-8 encodings.

Because interoperable JSON numbers are not safe for the full unsigned 64-bit range, every 64-bit integer in the manifest and footer is encoded as a canonical base-10 string, not a JSON number. Unsigned decimal strings MUST match `0|[1-9][0-9]*` and MUST parse within 0 to 2^64−1. Signed decimal strings MUST match `0|-?[1-9][0-9]*` and MUST parse within −2^63 to 2^63−1. A negative zero representation is forbidden. Exponents, decimal points, plus signs, whitespace, and leading zeroes are forbidden. JSON integer fields MUST be integral JSON numbers within the interoperable safe-integer range −(2^53−1) through +(2^53−1), with each field further restricted below.

Each file entry has exactly:
- id: unique lowercase hexadecimal 16-byte nonzero object ID.
- path: normalized relative path.
- kind: file or directory.
- size: canonical decimal string representing unsigned 64-bit logical size; zero for directories.
- mtime_ns: nullable canonical decimal string representing signed 64-bit Unix timestamp in nanoseconds.
- mode: nullable JSON integer in the inclusive range 0 through 4095 (octal 07777), representing portable permission and special mode bits.
- chunks: array, empty for directories and empty files.

Each chunk descriptor has exactly:
- sequence: canonical decimal string representing the DATA record sequence number.
- index: JSON integer in the inclusive range 0 through 4,294,967,295, representing the chunk index.
- offset: canonical decimal string representing the absolute byte offset of the DATA record header from archive start.
- plain_length: canonical decimal string representing the uncompressed length.

Paths and file IDs MUST be unique. Every DATA record MUST be referenced exactly once. Chunk indices MUST be contiguous from zero. The sum of chunk plain lengths MUST equal the file size. Directories MUST have zero size and no chunks.

Manifest plaintext is limited to 64 MiB. Implementations MAY impose lower configurable limits for manifest bytes, file count, chunk count, path length, and aggregate decoded metadata. Limits MUST be checked while parsing, before allocating arrays or strings based on untrusted declared counts. The parser MUST NOT preallocate from a count until that count has been validated against the configured limit and the remaining input length.

### 8.2 Exact schema and numeric validation

The MANIFEST top-level value MUST be a JSON object containing exactly `schema`, `archive_id`, and `files`. `schema` MUST be the JSON integer `1`. `archive_id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST equal the header archive ID. `files` MUST be an array.

Each file object MUST contain exactly `id`, `path`, `kind`, `size`, `mtime_ns`, `mode`, and `chunks`. `id` MUST be exactly 32 lowercase hexadecimal ASCII characters and MUST NOT encode an all-zero object ID. `path` MUST be a non-empty string satisfying Section 8.1. `kind` MUST be exactly `file` or `directory`. `size` MUST be a canonical unsigned 64-bit decimal string. `mtime_ns` MUST be either JSON null or a canonical signed 64-bit decimal string. `mode` MUST be either JSON null or an integer from 0 through 4095 inclusive. `chunks` MUST be an array.

Each chunk object MUST contain exactly `sequence`, `index`, `offset`, and `plain_length`. `sequence` and `offset` MUST be canonical unsigned 64-bit decimal strings. `index` MUST be an integer from 0 through 4,294,967,295 inclusive. `plain_length` MUST be a canonical unsigned decimal string from 1 through 16,777,216 inclusive.

Unknown keys MUST be rejected in v1.0. Missing keys, wrong JSON types, null values where not explicitly allowed, out-of-range values, and duplicate keys MUST be rejected. Booleans MUST NOT be accepted as integers. Parsers MUST distinguish JSON booleans from JSON numbers even in languages where the runtime type system aliases them.

The `files` array MUST be strictly sorted by the unsigned bytewise lexicographic order of each path's UTF-8 encoding. Equal or descending adjacent path encodings MUST be rejected. File IDs MUST be unique. Paths MUST be unique after NFC normalization and the collision checks in Section 8.1.

For a directory, `size` MUST be `0` and `chunks` MUST be empty. For a file, chunk indices MUST start at zero and increase by exactly one. The sum of `plain_length` values MUST be computed with checked arithmetic and MUST equal `size`. An empty file MUST have size `0` and no chunks; a non-empty file MUST have at least one chunk. Each chunk sequence MUST identify one DATA record, and each DATA record MUST be referenced exactly once. The sequence and offset in each descriptor MUST match the scanned record's authenticated framing. A descriptor MUST NOT be accepted solely because its manifest fields are internally consistent.

The FOOTER object MUST contain exactly the fields and types defined in Section 10. `schema` MUST be the JSON integer `1`. Its decimal-string fields MUST obey the unsigned 64-bit rules above. `data_record_count` MUST equal the number of DATA records. `manifest_sequence` MUST equal `data_record_count`. `total_record_count` MUST equal `data_record_count + 2`, using checked arithmetic. `manifest_offset` MUST equal the actual absolute offset of the MANIFEST record header. The FOOTER record sequence MUST equal `data_record_count + 1`.

JCS canonicalization MUST be checked against the original plaintext bytes. Parsing and then reserializing to a different canonical representation MUST NOT be treated as proof that the original input was canonical.

, `COM1` through `COM9`, and `LPT1` through `LPT9`. The `COM` and `LPT` ranges also include names ending in superscript digits U+00B9, U+00B2, and U+00B3.

A component MUST NOT contain a colon, which also excludes Windows alternate data stream syntax. Symlinks, hard links, alternate data streams, sparse files, and special device files are unsupported in v1.0.

#### Length limits

- Each component MUST be at most 255 bytes after UTF-8 encoding.
- The complete relative path, including `/` separators, MUST be at most 240 UTF-16 code units.
- Implementations MUST enforce limits before creating filesystem objects. The extraction root itself is outside this relative-path limit; if the host cannot represent the resulting destination path, extraction MUST fail safely without truncation or path rewriting.

#### Collision and hierarchy rules

Writers MUST reject a path set that would collide on any supported target platform. Readers MUST independently repeat these checks before extraction; they MUST NOT trust the writer's validation.

For each path, define its collision key by applying Unicode 15.1.0 Default Full Case Folding to the NFC path, then normalizing the result to NFC. Two paths with the same collision key MUST be rejected, even if their original UTF-8 byte sequences differ.

The same collision rule MUST be applied to every path prefix, component by component. If two paths use different spellings for a parent directory but those parent components have the same collision key, the archive MUST be rejected. This prevents implicit directory collisions on case-insensitive filesystems.

A file path MUST NOT also be the parent of another path. For example, an archive MUST reject both a file named `docs` together with `docs/readme.txt`, and any equivalent conflict after collision-key comparison. Explicit directory entries and implicit parent directories MUST agree on one exact NFC spelling. Duplicate paths, duplicate file IDs, and conflicting file/directory identities MUST be rejected.

Writers MUST sort manifest paths by unsigned bytewise lexicographic order of their NFC UTF-8 encodings. Collision checks MUST NOT change this sort order. Readers MUST verify the ordering and all collision rules before extraction. No path may resolve outside the extraction root.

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
2. Confirm JCS and define exact JSON integer constraints. **Candidate schema and numeric rules added in Alpha 0.06; independent review and conformance vectors remain required.**
3. Define exact Zstandard frame constraints and decoder window limits. **Addressed in Alpha 0.05; requires implementation-level conformance testing.**
4. Decide whether JSON metadata is acceptable for large archives and constrained devices.
5. Pin Unicode normalization version and portable path collision behavior. **Addressed at candidate-specification level in Alpha 0.07; cross-platform conformance tests remain required.**
6. Specify platform-safe atomic replacement and crash durability.
7. Create byte-level positive and negative test vectors, including exact AAD.
8. Independently review nonce and record-count limits.
9. Define stronger cross-checks between footer, manifest, and scanned records if needed.
10. Review the security of the complete construction before freezing.

Until these items are resolved and test vectors exist, this remains an unfrozen NXC v1 candidate.
