# Changelog

## Unreleased

### Security and implementation
- Added handle-based staged file writing with partial-write handling and FlushFileBuffers to the Windows filesystem POC. This flushes file data, not parent directory entries; the POC is still not integrated into archive operations.
- Added Windows POC tests for no-overwrite directory/file creation, idempotent handle closure, hard-link collision behavior, and explicit reporting when publication succeeds but temporary-name deletion cannot be marked.
- Added a local-drive Windows directory-tree walk from the volume root. Every path component is opened relative to the preceding handle; intermediate handles request traversal/read rights and the final handle requests child-creation rights. Reparse-point components are rejected. UNC and volume-GUID paths are currently unsupported.
- Extended the Windows handle-relative POC with relative directory/file creation and same-parent NTFS hard-link publication using no-overwrite semantics; the temporary name is marked for deletion by handle. The POC remains isolated from archive operations.
- Added an isolated Windows handle-relative directory-open proof of concept using NtCreateFile RootDirectory-relative opens, FILE_OPEN_REPARSE_POINT, and handle-based reparse inspection. It is not integrated into archive operations yet.
- Documented a Windows handle-relative traversal design based on Microsoft-documented NtCreateFile RootDirectory opens, reparse-point inspection, and no-overwrite handle-relative rename. This is research only; current Windows code remains path-based until a Windows CI-tested proof of concept exists.
- Added an Atheris full-record-scanner target with deterministic KDF/AEAD stubs, exercising record sequencing, bounded seeking, manifest validation, and footer consistency without claiming cryptographic fuzz coverage.
- Hardened header packing to reject non-bytes-like fields, invalid lengths, and binary representation errors through controlled FormatError results while accepting bytes-like inputs.
- Added strict writer-side record packing validation. Invalid field types, binary ranges, metadata layouts, and DATA compression lengths now fail with FormatError before bytes are emitted; the writer reuses the parser's structural checks.
- Added POSIX directory fsync after archive publication, extraction directory creation, extracted-file publication, and directory metadata restoration. Extracted file metadata is now applied before the file fsync. Directory-fsync errors abort with an explicit durability error; whole-extraction rollback is not provided.
- Added POSIX extraction destination-root identity checks at operation checkpoints; extraction aborts when the root path no longer identifies the directory opened at the start.
- Hardened POSIX source-tree enumeration, archive-output publication, and extraction with directory-handle-relative operations and no-follow opens.
- Added source identity checks covering device, inode, size, mode, modification time, and POSIX change time; reject source replacement and mutation detected during reads.
- Added static Windows reparse-point and junction checks for source trees, archive-output parents, and extraction destinations. Windows remains path-based and is not race-free against concurrent replacement.
- Enforced local ceilings of 262,144 DATA records, 250,000 manifest entries, 512 MiB Argon2 memory, and 1 TiB aggregate plaintext and DATA payload bytes.
- Restricted archived permissions to ordinary 0777 bits; setuid, setgid, and sticky bits are rejected and never restored.
- Made compressed DATA payloads strictly smaller than plaintext and tightened Zstandard frame/window validation.
- Clarified per-file extraction atomicity: a file is published only after its chunks authenticate, but earlier files are not rolled back if a later file fails.

### Tests and CI
- Added POSIX regression coverage for directory fsync presence, metadata-before-fsync ordering, and explicit handling of directory-fsync failures; all passed in CI run `52445203996`.
- Added and verified a controlled destination-root replacement regression test; the opened root descriptor prevents redirection and the path-identity check reports the replacement (Ubuntu CI run `52443944378`).
- Removed macOS from the active development scope; no macOS CI, compatibility, or support claim is planned.
- Added source/output parent-swap, source replacement, source mutation, metadata-change, junction, resource-limit, special-mode, Zstandard, and per-file extraction regression tests.
- Added Atheris smoke fuzzing for framing/manifest validation and bounded Zstandard decoding. Ubuntu CI runs each target for 10 seconds and retains generated corpora as 30-day artifacts.
- Updated the Go reference implementation to Go 1.26.0 and `golang.org/x/crypto` 0.62.0; pinned `golang.org/x/sys` and `x/crypto` checksums in `go.sum`.
- Updated GitHub Actions to v7 and enabled weekly Dependabot proposals for Python, Go modules, and workflow actions.
- Current full test evidence: Ubuntu 97 passed / 30 skipped; Windows 113 passed / 14 skipped (run [52452990266](https://github.com/dhanzwh/NexaChainHash/actions/runs/52452990266)). The independent Go reference tests and `go mod tidy` checksum-drift check passed on both platforms. The Ubuntu fuzz-smoke job completed 151,042 framing/manifest iterations, 166,114 full record-scanner iterations, and 2,152,296 Zstandard iterations without a reported crash; its generated corpora are retained as a 30-day artifact. The scanner target stubs KDF/AEAD and does not fuzz cryptographic implementation.
- macOS is out of scope for current development. Android Termux is not currently verified by a device run.

Historical milestone notes are retained here for traceability. The active task tracker is [the roadmap](docs/roadmap.md); no new Alpha milestone labels are being created.

## [Alpha 0.10] - 2026-12-28

### Documentation correction (resolved)

A documentation-only correction plan was recorded before this follow-up commit. The accidental literal newline escape sequences have been replaced with real line breaks, and the status below now distinguishes local tests from pending platform CI.

### Implemented: executable command-line prototype

The pre-implementation scope and exact file list were recorded in the preceding planning commits.

**Implementation completed:**
- Added the `nxc` Python console program with `create`, `list`, `verify`, and `extract` commands.
- Added Argon2id, HKDF-SHA-512, XChaCha20-Poly1305, and bounded Zstandard/stored chunk processing.
- Added authenticated manifest/footer scanning, per-operation no-echo password prompts, path validation, and temporary-file extraction without implicit overwrite.
- Added source-change detection during file creation, bounded record/KDF/extraction limits, and best-effort cleanup of mutable secret buffers.
- Added automated tests, platform CI configuration, CLI documentation, architecture/specification consistency updates, and Python cache exclusions.

**Implementation constraints:**
- Use established dependencies for Argon2id, XChaCha20-Poly1305, and Zstandard. Do not implement cryptographic primitives.
- Require password entry separately for every archive-access operation. Do not accept password command-line arguments or persist credentials.
- Authenticate records before decompression and validate the manifest/footer before extraction.
- Use bounded chunk processing, temporary output files, and path traversal/collision defenses.
- Keep the CLI headless and avoid GUI dependencies. Report actual test results by platform.
- Preserve the v1 candidate layout where implementable. Any specification gap or incompatibility discovered during coding must be documented rather than silently guessed.

**Alpha 0.10 test outcome:**
- Local Linux environment: **10 tests passed**.
- CLI smoke test using the normal 256 MiB / 3-pass / 4-lane profile: create, list, verify, extract, and byte-for-byte output comparison passed.
- Editable package installation and `nxc --help` checks passed.
- GitHub Actions matrix is configured for Ubuntu, macOS, and Windows. Hosted CI results are pending; Android Termux has not been tested in this environment.
- The implementation remains experimental pending independent vector reproduction, format review, and broader platform testing.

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

## Next planned work

- Complete or explicitly fail closed on Windows handle-relative source and extraction traversal; static reparse-point checks are not race-free.
- Review directory synchronization, crash recovery, metadata restoration, and temporary-file cleanup across supported filesystems.
- Expand fuzzing beyond short CI smoke runs, triage findings, and preserve minimized regression cases.
- Validate the CLI on Android Termux and restore macOS CI only when a reliable runner is available.
- Obtain independent security review before freezing the candidate format or making production-security claims.

The archive format remains experimental and is not frozen.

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
