# Development Roadmap

## Alpha 0.01: Repository and design foundation

- [x] Initialize project documentation.
- [x] Record initial cryptographic architecture.
- [x] Record threat model and security invariants.
- [x] Draft logical archive structure.
- [x] Supersede the initial structural draft with a byte-level candidate specification.

## Alpha 0.02: Specification hardening

- [x] Publish candidate fixed-header layout, field widths, and byte order.
- [x] Define candidate master-key wrapping AAD byte-for-byte.
- [x] Define record framing, record types, sequence rules, and parser limits.
- [x] Define candidate canonical manifest and footer schemas.
- [x] Define nonce generation and per-key record-count limit.
- [x] Define initial KDF profile and reader resource ceilings.
- [x] Define path normalization and extraction safety requirements.
- [ ] Independently review every byte offset, AAD input, and length calculation.
- [ ] Finalize JSON integer constraints, Unicode version, and platform path-collision rules.
- [ ] Finalize Zstandard framing/window limits and remove or fully specify LZMA2.
- [ ] Decide metadata/index scalability for large archives and constrained devices.
- [ ] Define crash durability and atomic replacement behavior per supported platform.
- [ ] Publish positive and negative byte-level test vectors.
- [ ] Review the complete candidate against the threat model and resolve findings.

**Exit gate:** Alpha 0.02 is not complete until the review blockers are resolved and test vectors allow independent implementations to agree byte-for-byte. The current specification is a candidate, not a frozen format.

## Alpha 0.03: Cryptographic prototype

- [ ] Select maintained, audited library bindings for Argon2id, HKDF-SHA-512, and XChaCha20-Poly1305.
- [ ] Implement password-to-KEK derivation.
- [ ] Implement master-key generation and wrapping.
- [ ] Implement domain-separated key derivation.
- [ ] Add known-answer tests and negative tests.
- [ ] Add secret-handling and error-path review.

No custom cryptographic primitive is permitted.

## Alpha 0.04: Container core

- [ ] Implement bounded header parser.
- [ ] Implement encrypted record writer and reader.
- [ ] Implement encrypted manifest and authenticated footer.
- [ ] Implement corruption and truncation detection.
- [ ] Add parser fuzzing and mutation tests.

## Alpha 0.05: Compression integration

- [ ] Integrate Zstandard.
- [ ] Integrate optional LZMA2 only if its v1 framing profile is approved.
- [ ] Add chunk pipeline and bounded buffers.
- [ ] Enforce decompression resource limits.
- [ ] Verify authenticate-before-decompress behavior.

## Alpha 0.06: Archive operations

- [ ] Create archives.
- [ ] List files only after successful unlock.
- [ ] Extract individual files and directories.
- [ ] Support safe temporary-file publication.
- [ ] Implement password rewrapping with crash-safe updates.

## Alpha 0.07: Platform and performance work

- [ ] Establish CPU-only baseline.
- [ ] Add SIMD and multithreaded paths where beneficial.
- [ ] Benchmark representative desktop and Android devices.
- [ ] Evaluate optional GPU compression backends.
- [ ] Verify cross-platform interoperability.

## Beta: Security and compatibility

- [ ] Complete format test vectors.
- [ ] Fuzz parsers and archive operations.
- [ ] Conduct independent cryptographic review.
- [ ] Conduct implementation security review.
- [ ] Resolve all critical and high-severity findings.
- [ ] Freeze a versioned interoperability specification.

## Release gate

NXC must not be described as production-secure until the complete construction and implementation have passed independent review and the project has a documented security response process.


## Alpha 0.08: Crash-safe password rotation design

- [x] Define password rotation as master-key rewrapping, not content re-encryption.
- [x] Correct record AAD to exclude mutable password-envelope fields while binding immutable header identity and archive ID.
- [x] Specify a same-directory temporary archive and byte-for-byte preservation of the encrypted record stream.
- [x] Define full source/destination validation, file synchronization, atomic replacement, and directory durability reporting.
- [x] Define interruption recovery and safe handling of abandoned temporary files.
- [x] Define source locking, source-change detection, and filesystem metadata preservation requirements.
- [x] Define fail-safe behavior and explicit alternate-output fallback when atomic replacement is unavailable.
- [x] Add headless CLI test requirements for interruption and recovery across Windows, Linux, macOS, and Android Termux.

**Exit gate:** Candidate specification complete; implementation and platform verification remain outstanding. The original archive must remain usable if rotation is interrupted before publication. A completed rotation must produce an archive whose new password unwraps the same master key and whose encrypted record stream is byte-for-byte unchanged. No implementation or platform guarantee may be claimed without tests on that platform.

## Next planned upgrade: Alpha 0.09

**Feature: One-time password handling rules and independent test-vector reproduction**

- [ ] Specify that each archive operation requires the user to enter the password again; NXC must not persist or automatically reuse it.
- [ ] Distinguish per-operation password entry from a cryptographically single-use password.
- [ ] Define in-memory secret lifetime and best-effort cleanup expectations for passwords, KEKs, and unwrapped master keys.
- [ ] Regenerate the DATA-record fixture using the Alpha 0.08 record-AAD construction.
- [ ] Independently reproduce the existing primitive and header fixtures with a second implementation.
- [ ] Add a complete canonical MANIFEST and FOOTER archive fixture.
- [ ] Add negative vectors for malformed canonical JSON, tampering, truncation, record-order errors, and footer inconsistencies.
- [ ] Document reproducible fixture-generation commands and exact dependency versions.

**Exit gate:** Password persistence behavior is unambiguous, current fixtures are independently reproduced, and a complete archive fixture is byte-exact. Do not claim cross-platform secret-memory erasure because ordinary application runtimes and operating systems cannot guarantee it.

- [ ] Regenerate the DATA-record fixture using the Alpha 0.08 record-AAD construction.
- [ ] Independently reproduce the existing primitive and header fixtures with a second implementation.
- [ ] Add a complete canonical MANIFEST and FOOTER archive fixture.
- [ ] Add negative vectors for malformed canonical JSON, tampering, truncation, record-order errors, and footer inconsistencies.
- [ ] Document reproducible fixture-generation commands and exact dependency versions.

**Exit gate:** All current fixtures must be independently reproduced and a complete archive fixture must be byte-exact before the format candidate advances toward implementation freeze.
