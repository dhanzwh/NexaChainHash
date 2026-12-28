# NXC Architecture

**Document status:** Architecture overview for the current executable prototype  
**Normative status:** Non-normative. Subject to cryptographic and implementation review.

## 1. Design goals

NXC is intended to be a portable archive format with compression and authenticated encryption. Its design separates the archive container, compression pipeline, cryptographic key management, and platform acceleration.

The balanced profile prioritizes strong, established cryptography while keeping memory and latency practical across desktop and mobile devices.

## 2. Selected cryptographic components

| Purpose | Candidate |
|---|---|
| Password-based key derivation | Argon2id |
| Archive master key | 32 random bytes from a CSPRNG |
| Key derivation | HKDF-SHA-512 |
| Authenticated encryption | XChaCha20-Poly1305 |
| Content compression | Zstandard frame or stored chunk; LZMA2 deferred |

No custom cipher, MAC, KDF, or random-number generator will be designed by this project.

## 3. Key hierarchy

1. Generate a fresh 256-bit master key for each archive using the operating system's cryptographically secure random generator.
2. Generate a fresh 128-bit password salt.
3. Encode the password using a precisely specified Unicode policy. The current proposal is Unicode NFC followed by UTF-8. The exact normalization version and handling of invalid input must be specified and tested before the format is frozen.
4. Run Argon2id with the stored, validated parameters to derive a 32-byte key-encryption key (KEK).
5. Use XChaCha20-Poly1305 to wrap the master key. The wrapped master key is authenticated against the exact header prefix (bytes 0–67). Record AAD binds that same 68-byte fixed-header prefix plus the complete record header.
6. Use HKDF-SHA-512 with the archive identifier and distinct context labels to derive independent keys for data, manifest, and footer records. The v1 candidate does not define a separate index key; the encrypted manifest is the authenticated index.

The exact v1 candidate context labels are `NXC-v1/data`, `NXC-v1/manifest`, and `NXC-v1/footer`. Labels are case-sensitive ASCII byte strings with no terminating NUL. Labels are domain-separation inputs, not secret values.

The password-derived KEK must not be reused directly as the file-data key.

## 4. KDF policy

The initial benchmark candidate is Argon2id with:

- Memory: 256 MiB
- Passes: 3
- Parallelism: 4
- Salt: 16 bytes
- Output: 32 bytes

These are provisional engineering values, not a universal security guarantee. Benchmark unlock latency and peak memory on representative low-memory and high-performance devices before freezing a profile.

Readers must validate KDF parameters against implementation-defined resource ceilings before allocating memory or running Argon2id. Readers must not silently downgrade parameters. Unsupported or excessive parameters must produce a clear failure.

The archive format must identify the KDF and its parameters explicitly. Future profiles may be added with versioned identifiers.

## 5. Data encryption and nonce policy

Use XChaCha20-Poly1305 for authenticated encryption of each independently stored encrypted record.

- Key size: 32 bytes.
- Nonce size: 24 bytes.
- Authentication tag: 16 bytes.
- Nonces must be generated using a cryptographically secure random generator.
- Nonce reuse under the same key is forbidden.
- Every encrypted record must bind its archive ID, record type, object/file ID, chunk index, and relevant interpretation-critical fields through associated data.
- The implementation must define record-count and per-key usage limits and test nonce generation and handling.

The large XChaCha nonce makes random nonce generation practical, but it does not excuse a broken RNG, accidental key reuse, or missing usage limits.

## 6. Chunk pipeline

The current prototype implements the following write pipeline:

1. Discover files and collect metadata.
2. Split file data into bounded chunks.
3. Compress each chunk independently.
4. Encrypt and authenticate the compressed chunk.
5. Write the encrypted record.
6. Build and encrypt an authenticated manifest describing files and their chunk records.
7. Finalize an authenticated footer only after all required records are successfully written.

The current prototype implements the following read pipeline:

1. Validate public framing and resource limits.
2. Derive the KEK and authenticate/decrypt the wrapped master key.
3. Derive working keys.
4. Authenticate and decrypt the manifest.
5. Locate the requested records.
6. Authenticate each chunk before passing its plaintext to the decompressor.
7. Decompress into bounded buffers and write to a controlled destination.

Unauthenticated plaintext must never be passed to a decompressor or exposed as extracted file content.

## 7. Metadata privacy

The encrypted manifest should contain filenames, directory hierarchy, file sizes, timestamps, attributes, compression descriptors, and chunk mappings.

The public header necessarily exposes some information needed to identify and unlock the archive, including format version, cryptographic suite identifiers, KDF parameters, salt, archive identifier, and wrapped-key material. Total archive size and physical record lengths may also reveal approximate data volume.

Optional padding may reduce size leakage, at a storage cost. Padding policy is not yet specified.

## 8. Compression and acceleration

Compression and encryption are separate stages. Compression happens before encryption because ciphertext is not usefully compressible.

Zstandard is the proposed default. LZMA2 is an optional high-compression mode. The initial implementation should use established libraries rather than inventing a new compression algorithm.

CPU-only operation is mandatory. SIMD and multithreading may be used where supported. GPU acceleration is optional and applies to suitable compression workloads only. GPU availability must never be a security requirement or a condition for opening an archive.

## 9. Per-operation password handling

Each separate operation that accesses an encrypted archive requires explicit password entry, including inspection/listing and extraction. The password is never stored in the archive and the application must not persist or automatically reuse it between operations. A later operation may use the same password, but the user must enter it again.

The application should use no-echo terminal input where interactive, avoid command-line arguments and environment variables for secrets, and never log credentials or derived keys. Password, KEK, and master-key buffers should be kept only as long as required and cleared on a best-effort basis. Guaranteed erasure from operating-system memory, swap, crash dumps, or runtime copies cannot be promised.

Password rotation is not part of the current v1 feature scope. Any future password-change feature requires separate design review.

## 10. Failure behavior

Authentication failure, malformed records, unsupported algorithms, missing required chunks, and inconsistent manifests must fail closed.

A user-facing message may say “Incorrect password or damaged archive” because an AEAD failure does not always distinguish a wrong password from corruption or tampering.

No partial plaintext should be accepted as a successful extraction. Extraction should use temporary destination files and publish them only after the relevant file has been fully authenticated and reconstructed.

## 11. Security limitations

The design cannot protect plaintext or keys from a sufficiently privileged attacker controlling a device while the archive is unlocked. It cannot prevent password capture, coercion, or all side-channel attacks. Offline password guessing remains possible; Argon2id increases the cost per guess but does not make weak passwords safe.

The byte-level candidate is documented in [format-v1-spec.md](format-v1-spec.md). The DATA-record fixture in [test-vectors-v1.md](test-vectors-v1.md) uses the current complete-header-prefix record-AAD construction, but still requires independent reproduction. Both remain under review and are not frozen. The complete format and implementation require independent review before any production security claim.


## 12. Current implementation notes

The first executable implementation is a Python command-line prototype using `argon2-cffi` for Argon2id and native libsodium/libzstd libraries through narrow `ctypes` adapters for XChaCha20-Poly1305 and Zstandard. It implements create, list, verify, and extract operations with per-operation no-echo password prompts. The parser applies local caps of 262,144 DATA records and 250,000 manifest entries, a 512 MiB Argon2 memory ceiling, and a 1 TiB aggregate plaintext and DATA-payload budget.

The implementation is not a format freeze. The current test vectors have not been independently reproduced, the full archive fixture is pending, and cross-platform native-library and filesystem behavior remains to be tested. See [CLI limitations](cli.md).
