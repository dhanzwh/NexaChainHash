# NXC Threat Model

**Status:** Draft; candidate format not frozen

## 1. Assets

NXC is intended to protect:

- File contents.
- Filenames and directory hierarchy.
- File sizes, timestamps, and attributes stored in the manifest.
- Archive structure and chunk mappings.
- Cryptographic keys and password-derived material while the application is operating.

## 2. Adversaries

The design considers an attacker who can obtain, copy, inspect, modify, truncate, reorder, or replay an archive without having the correct password.

The attacker may have substantial CPU, GPU, and specialized hardware resources and may perform password guesses offline.

## 3. Security objectives

| Threat | Objective |
|---|---|
| Stolen locked archive | Confidentiality of file contents and sensitive metadata |
| Offline password guessing | Increase cost per guess with Argon2id |
| Ciphertext modification | Detect tampering with AEAD |
| Chunk substitution or reordering | Bind record identity and position through authenticated data and manifest checks |
| Record deletion or truncation | Detect missing records and incomplete archive state |
| Header modification | Authenticate security-critical header fields |
| Malformed archive | Reject safely with strict bounds and resource limits |
| Decompression bomb | Enforce output, ratio, nesting, and resource limits |
| Privileged file modes | Reject and strip setuid, setgid, and sticky permission bits |
| Per-file partial output | Do not publish an individual file until all of its chunks authenticate; whole-archive rollback is not guaranteed |

## 4. Out of scope

The initial design does not claim to defend against:

- Malware or a privileged attacker on the device while the archive is unlocked.
- Keyloggers, screen capture, password theft, or user coercion.
- A compromised operating system or compromised cryptographic library.
- All physical, timing, cache, power, or other side-channel attacks.
- Weak or reused passwords.
- Destruction or denial of access to the archive.
- Automatic rollback of files already published if a later file or filesystem operation fails during extraction. NXC stages and publishes each file atomically, but the complete multi-file extraction is not one transaction.
- A concurrent hostile process that can modify the extraction destination tree while extraction is running. POSIX directory-handle traversal and destination-root identity checks reduce pathname-redirection exposure but are not a complete race-free sandbox. Windows currently performs path-based checks, including static reparse-point/junction detection, and remains vulnerable to concurrent replacement.
- A concurrent hostile process that can replace or mutate the source directory tree during archive creation. POSIX source directories are enumerated through opened directory descriptors with no-follow child opens and identity checks; regular files are subsequently opened with no-follow semantics and checked against enumeration identity, including device, inode, size, mode, modification time, and change time. This narrows directory-component replacement races, but path-based file reopening and later filesystem mutation are not a complete snapshot guarantee. Windows source enumeration remains path-based; static reparse points are rejected, but concurrent replacement is not prevented. POSIX archive output publication is anchored to an opened parent directory handle and checks that the named parent still identifies that directory before returning; Windows output-parent checks remain preflight-only.
- Traffic analysis or all inference from archive size and access patterns.

## 5. Offline password attacks

A copied archive allows offline password guesses. There is no server-side rate limiter in a standalone archive that can prevent this.

Argon2id is selected to make each guess expensive in both memory and computation. It does not make guessing impossible. Password entropy remains essential.

The format must not store a separate fast password hash or other unnecessary cheap verifier. A candidate password is checked through the authenticated master-key wrapping operation after the KDF has run.

## 6. Metadata leakage

The manifest is encrypted. The public header must still expose the information required to identify the format and derive the wrapping key, including KDF parameters and salt. The total archive size and physical layout may leak approximate content volume.

Padding can reduce some size leakage but cannot eliminate all side channels. Padding is a future optional profile, not a claim of complete metadata secrecy.

## 7. Malicious input and denial of service

All untrusted lengths, offsets, counts, identifiers, KDF parameters, compression parameters, and allocation requests must be validated before use.

KDF resource ceilings must be checked before running Argon2id. Decompression must enforce configurable output and resource limits. Parsers must not trust unauthenticated offsets or sizes as safe allocation instructions. The implementation also caps aggregate DATA plaintext and ciphertext payload bytes during record scanning before any full verification or extraction pass.

## 8. Security invariants

1. No plaintext is released from an encrypted record until its authentication tag has been verified.
2. No unauthenticated plaintext is passed to a decompressor.
3. No nonce is reused with the same AEAD key.
4. No archive is considered complete without a valid authenticated completion structure.
5. No manifest is trusted until authenticated.
6. Unknown or unsupported cryptographic suites fail closed.
7. KDF parameters are bounded before expensive work.
8. Each extracted file is staged in a temporary file and published only after all of that file's chunks authenticate. Extraction is not atomic across the entire archive; earlier files may remain if a later file fails.
9. POSIX extraction, source-directory enumeration, and archive-output publication use opened directory descriptors and no-follow operations where available. Extraction additionally compares the destination-root path identity with its opened descriptor at operation checkpoints and aborts when a replacement is observed. POSIX archive-output publication and extraction directory-entry/metadata changes are fsynced; file contents and restored file metadata are fsynced before extraction publication. A directory-fsync failure aborts the operation, but previously published extraction files may remain. These checks are not a complete race-free guarantee or a universal power-loss guarantee. Windows reparse-point detection is preflight-only and does not prevent a concurrent replacement; equivalent directory-handle durability is not implemented there.
10. Secret keys and password material are not written to logs.
11. Archive permission metadata is restricted to ordinary 0777 bits; setuid, setgid, and sticky bits are rejected and never restored.
12. The project makes no “unbreakable” or government-proof security claim.

## 9. Validation requirements

Before a production release, the project needs cryptographic test vectors, mutation tests, parser fuzzing, decompression-bomb tests, cross-platform interoperability tests, memory-handling review, and independent cryptographic review.
