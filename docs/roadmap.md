# Development Roadmap

## Alpha 0.01: Repository and design foundation

- [x] Initialize project documentation.
- [x] Record initial cryptographic architecture.
- [x] Record threat model and security invariants.
- [x] Draft logical archive structure.
- [ ] Review and resolve format-level open questions.
- [ ] Define normative binary encoding and test vectors.

## Alpha 0.02: Specification hardening

- [ ] Define exact header bytes, field widths, byte order, and canonical encodings.
- [ ] Define master-key wrapping AAD byte-for-byte.
- [ ] Define encrypted record framing and bounded parsing rules.
- [ ] Define manifest and index encoding.
- [ ] Define footer authentication and crash-recovery behavior.
- [ ] Define nonce generation, record-count limits, and key-usage limits.
- [ ] Define KDF profiles and reader resource ceilings.
- [ ] Define path normalization and extraction safety rules.
- [ ] Review the design against the threat model.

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
- [ ] Integrate optional LZMA2.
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
