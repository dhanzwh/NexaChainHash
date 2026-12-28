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

## Alpha 0.08: Password rotation proposal (superseded in Alpha 0.09)

- [x] Define password rotation as master-key rewrapping, not content re-encryption.
- [x] Correct record AAD to exclude mutable password-envelope fields while binding immutable header identity and archive ID.
- [x] Specify a same-directory temporary archive and byte-for-byte preservation of the encrypted record stream.
- [x] Define full source/destination validation, file synchronization, atomic replacement, and directory durability reporting.
- [x] Define interruption recovery and safe handling of abandoned temporary files.
- [x] Define source locking, source-change detection, and filesystem metadata preservation requirements.
- [x] Define fail-safe behavior and explicit alternate-output fallback when atomic replacement is unavailable.
- [x] Add headless CLI test requirements for interruption and recovery across Windows, Linux, macOS, and Android Termux.

**Disposition:** Superseded. Password rotation is not required for NXC v1. Alpha 0.09 restores record AAD to bind the complete 68-byte fixed-header prefix and defines per-operation password entry instead.

## Alpha 0.09: Per-operation password authentication

- [x] Require explicit password entry for every separate archive-access operation, including inspection/listing and extraction.
- [x] Clarify that the password may be re-entered and is not cryptographically single-use.
- [x] Prohibit persistent password/key storage and automatic unlock caching.
- [x] Define short-lived secret handling and best-effort cleanup without claiming guaranteed RAM erasure.
- [x] Remove password rotation from the NXC v1 feature requirements.
- [x] Restore record AAD to the complete fixed-header prefix (bytes 0–67) plus the complete record header.
- [x] Restore the existing DATA-record fixture as the current candidate AAD construction, pending independent reproduction.

**Exit gate:** Password persistence behavior is unambiguous. The archive never contains the password, and each separate access operation requires the user to enter it again. No claim of guaranteed secret-memory erasure is permitted.

## Alpha 0.10: Executable command-line prototype\n\n**Documentation bugfix plan:** correct accidental literal newline escape sequences in the Alpha 0.10 roadmap text and ensure its status distinguishes local passing tests from pending hosted CI and untested Termux.

- [x] Add a Python package with a portable `nxc` command-line entry point and pinned dependencies.\n- [x] Add `.gitignore` rules for Python caches, build artifacts, and local environments.\n- [x] Align the architecture and format specification text with the Alpha 0.09 password policy and Alpha 0.10 implementation scope.
- [x] Implement archive creation with per-file chunking, stored/Zstandard compression, fresh keys/nonces, and authenticated record writing.
- [x] Implement bounded archive scanning, password unlock, authenticated manifest/footer validation, and integrity verification.
- [x] Implement archive listing only after successful authentication.
- [x] Implement safe extraction with traversal/collision checks, temporary files, and no implicit overwrite.
- [x] Require no-echo password entry for each operation; never accept password command-line arguments or persist secrets.
- [x] Add headless tests for round-trip behavior, wrong passwords, tampering, truncation, malformed metadata, and unsafe paths.
- [x] Add CI for Ubuntu, macOS, and Windows; hosted results remain pending.
- [x] Document installation, commands, dependencies, known specification gaps, and experimental status.

**Exit gate:** Met for the available Linux environment: 10 tests passed, and a normal-profile CLI smoke round trip passed. Ubuntu/macOS/Windows CI is configured but not yet reported. Android Termux remains untested. The implementation remains experimental pending independent vector reproduction and platform validation.

## Alpha 0.11: Independent test-vector reproduction and complete archive fixture

- [ ] Independently reproduce Argon2id, HKDF-SHA-512, XChaCha20-Poly1305, header-wrapping, and DATA-record fixtures using independent implementations.
- [ ] Add a complete canonical MANIFEST and FOOTER archive fixture with exact offsets, sequences, and record counts.
- [ ] Add negative vectors for malformed canonical JSON, tampering, truncation, record-order errors, and footer inconsistencies.
- [ ] Document reproducible fixture-generation commands and exact dependency versions.

**Exit gate:** Current fixtures are independently reproduced and a complete archive fixture is byte-exact before the format candidate advances toward implementation freeze.
