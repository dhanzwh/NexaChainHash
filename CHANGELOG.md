# Changelog

All notable project changes are recorded here.

## [Alpha 0.10] - 2026-12-28\n\n### Documentation correction plan (bugfix-only)\n\nBefore the next documentation-only commit, correct the Alpha 0.10 status text: replace accidentally literal `\\n` sequences with real line breaks, rename the stale planned heading, and record the verified local test outcome plus pending hosted CI/Termux status. No implementation files will change.

### Planned: executable command-line prototype

The pre-implementation scope was recorded in the preceding planning commit. The implementation is now present in the repository.

**Files included in the implementation commit:**
- `pyproject.toml`: package metadata, supported Python baseline, pinned runtime dependencies, and the `nxc` console entry point.
- `src/nxc/__init__.py` and `src/nxc/cli.py`: command dispatch, no-echo per-operation password prompts, and user-facing errors.
- `src/nxc/format.py`: bounded v1 header/record serialization and parsing, key derivation, AEAD operations, manifest/footer validation, and safe archive scanning.
- `src/nxc/archive.py`: chunked create, list/verify, and safe extraction operations using stored and Zstandard chunks.
- `tests/`: headless unit, round-trip, wrong-password, tamper, truncation, path-safety, and resource-limit tests.
- `.github/workflows/ci.yml`: automated command-line test workflow on supported hosted operating systems.
- `README.md`, `docs/cli.md`, and `docs/roadmap.md`: installation, command reference, prototype limitations, and milestone status.\n\n**Implementation-plan addendum (recorded before the implementation commit):**\n- `docs/format-v1-spec.md`: remove the stale Alpha 0.08 password-change sentence that contradicts Alpha 0.09's explicit deferral of password rotation.\n- `docs/architecture.md`: align the overview with the actual Alpha 0.10 CLI and current compression scope.\n- `.gitignore`: exclude Python bytecode, test caches, build output, and local virtual environments.\n- `pyproject.toml`: require Python 3.13+, the first supported baseline that supplies the pinned Unicode 15.1.0 database in the tested runtime.\n\nThis addendum expands the exact implementation file list to include the documentation consistency fix and runtime baseline discovered during implementation review.

**Implementation completed:**\n- Added the `nxc` Python console program with `create`, `list`, `verify`, and `extract` commands.\n- Added Argon2id, HKDF-SHA-512, XChaCha20-Poly1305, and bounded Zstandard/stored chunk processing.\n- Added authenticated manifest/footer scanning, per-operation no-echo password prompts, path validation, and temporary-file extraction without implicit overwrite.\n- Added automated tests, platform CI configuration, CLI documentation, and Python cache exclusions.\n\n**Implementation constraints:**
- Use established dependencies for Argon2id, XChaCha20-Poly1305, and Zstandard. Do not implement cryptographic primitives.
- Require password entry separately for every archive-access operation. Do not accept password command-line arguments or persist credentials.
- Authenticate records before decompression and validate the manifest/footer before extraction.
- Use bounded chunk processing, temporary output files, and path traversal/collision defenses.
- Keep the CLI headless and avoid GUI dependencies. Report actual test results by platform.
- Preserve the v1 candidate layout where implementable. Any specification gap or incompatibility discovered during coding must be documented rather than silently guessed.

**Alpha 0.10 exit gate:**
- A working CLI can create, inspect/verify, and extract test archives.
- Round-trip and adversarial tests pass in the available environment.
- CI is configured, with platform results reported honestly.
- The implementation remains experimental until independent vector reproduction, format review, and broader platform testing are complete.

**Scope adjustment:** Independent cryptographic test-vector reproduction and the complete byte-exact MANIFEST/FOOTER fixture are deferred to Alpha 0.11 so the first executable prototype can be developed and tested as a coherent milestone.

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

## [Alpha 0.09] - 2026-12-28

### Added
- Defined per-operation password entry: every separate operation that accesses an encrypted archive requires explicit password entry again, including inspection/listing and extraction.
- Prohibited persistent password, KEK, and unwrapped master-key storage and automatic-unlock caching in the NXC v1 application model.
- Defined short-lived secret handling and best-effort cleanup expectations, without claiming guaranteed memory erasure.
- Clarified that the password can be re-entered and is not a cryptographically single-use token.

### Changed
- Removed password rotation from the NXC v1 feature requirements.
- Restored record AAD to the exact 68-byte fixed-header prefix plus the complete 76-byte record header.
- Restored the existing DATA-record fixture's AAD construction as the current candidate, pending independent reproduction.
- Superseded the Alpha 0.08 password-rotation proposal.

### Not implemented or verified
- No archive parser, writer, encryption engine, or CLI.
- No independent test-vector reproduction or complete MANIFEST/FOOTER fixture yet.
- No verified cross-platform secret-memory erasure guarantee.

## Next planned upgrade: Alpha 0.11

**Planned feature: Independent test-vector reproduction and complete archive fixture**

- Independently reproduce Argon2id, HKDF-SHA-512, XChaCha20-Poly1305, header-wrapping, and DATA-record fixtures using independent implementations.
- Add a complete canonical MANIFEST and FOOTER archive fixture with exact offsets, sequences, and record counts.
- Add negative vectors for malformed canonical JSON, tampering, truncation, record-order errors, and footer inconsistencies.
- Document reproducible fixture-generation commands and exact dependency versions.

This is a plan only. Alpha 0.11 is not implemented or released by this entry.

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
