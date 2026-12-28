# Changelog

All notable project changes are recorded here.

## Next planned upgrade: Alpha 0.08

**Planned feature: Crash-safe password rotation**

- Rewrap the existing 32-byte master key under a new password and fresh KDF salt/nonce.
- Preserve the encrypted record stream byte-for-byte; password rotation must not cryptographically re-encrypt archive contents.
- Specify same-directory temporary-file construction, complete-file validation, flush/sync ordering, and atomic replacement where the platform guarantees it.
- Define interruption recovery: the original remains authoritative until replacement; incomplete temporary files are never auto-promoted.
- Require fail-safe behavior when atomic replacement or required durability guarantees are unavailable, with an explicit alternate-output path.
- Define source locking/change detection and verification of the new wrapped master key before publication.
- Add headless interruption/recovery tests for Windows, Linux, macOS, and Android Termux.

This is a plan only. Alpha 0.08 is not implemented or released by this entry.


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
