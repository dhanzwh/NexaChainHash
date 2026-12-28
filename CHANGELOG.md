# Changelog

All notable project changes are recorded here.

## [Alpha 0.08] - 2026-12-28

### Added
- Defined password rotation as rewrapping the same master key under a fresh password salt, wrap nonce, and supported Argon2id profile.
- Defined crash-safe rotation through a same-directory temporary archive, full source and destination validation, byte-for-byte encrypted record-stream copying, file synchronization, and atomic replacement where supported.
- Defined interruption recovery, abandoned temporary-file handling, source locking/change detection, filesystem metadata preservation, and explicit alternate-output behavior when atomic replacement is unavailable.
- Corrected record AAD to bind immutable header identity fields and archive ID while excluding mutable password-envelope fields, allowing password rotation without invalidating existing record tags.
- Added headless cross-platform crash-interruption and recovery test requirements.

### Changed
- Marked the old DATA-record fixture as stale because it uses the superseded record-AAD construction.
- Updated architecture, README, roadmap, and audit documentation.

### Not implemented or verified
- No password-rotation implementation, parser, writer, or CLI.
- No regenerated current DATA-record fixture or independent reproduction.
- No crash-injection or filesystem atomicity/durability tests on Windows, Linux, macOS, or Android Termux.
- No production security or cross-platform compatibility claim.


## Next planned upgrade: Alpha 0.09

**Planned feature: One-time password handling rules and independent test-vector reproduction**

- Define the password as per-operation input: archive creation, inspection/opening, and extraction each require explicit password entry.
- Prohibit persistent password storage by the NXC application, archive format, configuration, logs, or unattended credential caching. Clarify that a password may be re-entered and is not a cryptographically single-use token.
- Define the lifetime and cleanup expectations for in-memory password, KEK, and unwrapped master-key material after each operation.
- Regenerate the DATA-record fixture using the Alpha 0.08 record-AAD construction.
- Independently reproduce primitive, header, and DATA-record fixtures with a second implementation.
- Add a complete canonical MANIFEST and FOOTER archive fixture with exact offsets, sequences, and record counts.
- Add negative vectors for malformed canonical JSON, tampering, truncation, record-order errors, and footer inconsistencies.
- Document reproducible fixture-generation commands and exact dependency versions.

- Regenerate the DATA-record fixture using the Alpha 0.08 record-AAD construction.
- Independently reproduce Argon2id, HKDF-SHA-512, XChaCha20-Poly1305, header, and DATA-record fixtures with a second implementation.
- Add a complete canonical MANIFEST and FOOTER archive fixture with exact offsets, sequences, and record counts.
- Add negative vectors for malformed JCS, record substitution/reordering, truncation, trailing bytes, and footer inconsistencies.
- Record exact tool/library versions and reproducible generation instructions.

Alpha 0.08 also corrects record AAD: the earlier construction authenticated password-specific salt/KDF fields and could not support rewrapping without changing record tags. The update binds immutable header identity fields instead and marks the old DATA-record fixture stale pending regeneration.

This is a plan only. Alpha 0.09 is not implemented or released by this entry.


## [Alpha 0.07] - 2026-12-28

### Added
- Pinned NXC v1.0 Unicode normalization and default full case-folding behavior to Unicode 15.1.0.
- Defined portable path component restrictions, Windows reserved-name rejection, UTF-8 component limits, and relative-path length limits.
- Defined deterministic full-case-fold collision keys, parent-directory spelling checks, and file/directory hierarchy conflict rejection.
- Established a headless command-line testing policy targeting Windows, Linux, macOS, and Android Termux.

### Changed
- Updated the format specification, README project status, and contribution guidance for Alpha 0.07.
- Marked A03-04 as specified at candidate level, pending cross-platform conformance testing.

### Not implemented
- No archive parser, writer, or CLI.
- No Unicode/path conformance test suite has been executed.
- No claim of verified interoperability across operating systems.


## [Alpha 0.06] - 2026-12-28

### Added
- Defined exact canonical decimal-string grammars and signed/unsigned 64-bit numeric ranges for manifest and footer fields.
- Defined accepted JSON types and ranges for schema identifiers, chunk indices, and portable mode bits.
- Added exact-key schema validation, strict file ordering and uniqueness checks, chunk-to-record cross-checks, and footer count/sequence consistency rules.
- Added parser guidance for validating untrusted collection counts before allocation.

### Changed
- Updated the NXC v1 specification status and README project status to Alpha 0.06.
- Marked the JSON schema and numeric-rule audit item as addressed at candidate-specification level, pending independent review and conformance vectors.

### Not implemented
- No archive parser or writer.
- No cryptographic implementation or independent cryptographic audit.
- No compression implementation or conformance test suite.
- No frozen interoperable binary format or production security claim.


## [Alpha 0.02] - 2026-12-28

### Added
- Added a byte-level NXC v1 candidate specification covering the fixed header, key wrapping, record framing, key separation, manifest, footer, streaming, and parser limits.
- Defined initial algorithm identifiers, KDF parameter bounds, record types, sequence rules, and authenticated-data construction.
- Added explicit path-safety and decompression-limit requirements.

### Changed
- Marked the Alpha 0.01 structural draft as superseded and historical.
- Updated the README to reflect the Alpha 0.02 specification phase.
- Clarified that the repository is private and currently has no license grant.

### Not implemented
- No archive parser or writer.
- No cryptographic implementation.
- No compression implementation.
- No GPU backend.
- No frozen interoperable binary format or production security claim.

## [Alpha 0.01] - 2026-12-28

### Added
- Initialized the NXC repository documentation.
- Recorded the initial security architecture and threat model.
- Added a non-normative draft of the version 1 archive layout.
- Added development milestones and contribution guidance.

### Not implemented
- No archive parser or writer.
- No cryptographic implementation.
- No compression implementation.
- No GPU backend.
- No stable binary compatibility or production security claim.


## Alpha 0.02 review update - 2026-12-28

- Added deterministic Argon2id v1.3, HKDF-SHA-512, and XChaCha20-Poly1305 primitive fixtures.
- Added a byte-exact 140-byte header and wrapped-master-key fixture.
- Added a byte-exact authenticated DATA-record fixture, including the 76-byte record header, AAD construction, ciphertext, and tag.
- Added negative-test requirements for tampering, malformed lengths, KDF changes, and authentication-before-decompression.
- Aligned architecture key separation and HKDF labels with the v1 candidate specification.
- The fixtures still require independent reproduction and a complete MANIFEST/FOOTER archive vector before format freeze.
