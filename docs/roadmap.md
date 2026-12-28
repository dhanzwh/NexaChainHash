# Development Roadmap

This roadmap tracks engineering work by task and workstream. The historical Alpha headings below describe past repository milestones only. No new Alpha version labels will be created.

## Active work queue

### Workstream 1: Independent conformance vectors

**Status: In progress**

Purpose: verify the cryptographic and serialization fixtures using a second implementation, then publish a complete deterministic archive fixture.

Planned changes:
- [x] Add a Go reference harness using `golang.org/x/crypto` v0.31.0 for Argon2id and XChaCha20-Poly1305; pin Go 1.23.0.
- [x] Run the independent Go harness and confirm the Argon2id, HKDF-SHA-512, XChaCha20-Poly1305, wrapped-header, DATA-record, and complete archive fixture values match on Ubuntu and Windows CI.
- [x] Add a deterministic complete archive fixture containing the fixed header, one DATA record, canonical MANIFEST, and canonical FOOTER.
- [x] Add a deterministic test-only fixture-generation command. Never use fixture keys or nonces in real archives.
- [x] Add Python known-answer tests and full-fixture reader verification.
- [x] Add Go reference checks for the primitive values, wrapped header, DATA record, and complete fixture.
- [x] Add and verify negative conformance coverage for tampering, truncation, non-canonical JSON, record ordering, duplicate metadata, and authenticated footer inconsistencies.
- [x] Document fixture generation, toolchain versions, fixture layout, and fixture hash in `docs/test-vectors-v1.md`.

Files planned for the first implementation batch:
- `tests/test_vectors.py`: known-answer and complete-archive conformance tests.
- `tests/fixtures/nxc-v1-complete.bin`: deterministic complete archive fixture.
- `scripts/generate_test_fixture.py`: deterministic fixture generator, clearly separated from production code.
- `docs/test-vectors-v1.md`: exact generation procedure, independent implementation details, fixture structure, and verification status.
- `docs/roadmap.md`: update task status only after implementation and tests are verified.

Exit criteria:
- The second implementation reproduces every existing primitive and record fixture byte-for-byte.
- The complete archive fixture is reproducible and accepted by the reader.
- Negative conformance cases fail closed.
- No result is described as independently reproduced unless the second implementation actually ran and matched.

### Workstream 2: Parser and archive safety hardening

**Status: In progress**

Purpose: make untrusted archive metadata fail closed before it can trigger oversized work, inconsistent parsing, or unsafe extraction.

**Current batch plan (recorded before implementation):**
- [x] `src/nxc/format.py`: centralize and enforce exact KDF parameter bounds on both header writing and reading; require exact integer types for DATA chunk indices; bound decimal-string lengths before integer conversion.
- [x] `src/nxc/archive.py`: apply the same KDF profile limits before archive creation; reject malformed manifest numeric fields consistently and retain bounded record scanning.
- [x] `tests/test_archive.py`: add adversarial cases for KDF boundary values, boolean/float chunk indices, oversized decimal strings, malformed metadata, record truncation, and tampering.
- [x] `docs/roadmap.md`: implementation status updated after Linux and Windows CI passed.

**Verified result:** commit `8462522` passed the Python test suite and independent Go vector checks on Ubuntu and Windows. The macOS job remains queued and is intentionally excluded from the active CI matrix for now; macOS support is not yet verified.

**Verified parser/fuzz result:** commit `b6a9e78` passed Python tests and independent Go vector checks on Ubuntu and Windows.
- [x] Reject excessive JSON nesting before recursive decoding.
- [x] Convert malformed Unicode serialization and parser inputs into controlled format errors.
- [x] Add deterministic regression tests for nesting limits, escaped surrogate input, and invalid input types.
- [x] Add a standalone Atheris mutation/fuzz target for header, record, and canonical JSON parsing.
- [x] Run the complete suite and independent Go vectors on Linux and Windows.

**Current negative-conformance batch:**
- [x] Reject non-contiguous DATA and MANIFEST sequence numbers; verified on Ubuntu and Windows.
- [x] Reject duplicate or misplaced metadata record types; verified on Ubuntu and Windows.
- [x] Reject authenticated FOOTER values that disagree with scanned records; verified on Ubuntu and Windows.
- [x] Confirm this batch on Linux and Windows CI (run 52315722968, commit 44e2018).

**Next extraction-safety batch (planned):**
- [x] Document the current path-based extraction race limitation and safe operating assumptions.
- [x] Add and pass Linux/Windows regression tests for pre-existing symlink destination roots, dangling symlink roots, and symlinked extraction parents.
- [ ] Reject symlinked ancestors of a not-yet-created destination before creating any directory.
- [ ] Design platform-specific no-follow directory traversal; do not assume Python `dir_fd` support is portable.
- [ ] Add deterministic tests for junction/reparse-point targets, parent replacement, and destination races where the platform permits.
- [ ] Keep the current implementation explicitly experimental until the supported race-resistance boundary is demonstrated.

**Verified result:** commit `b198485` passed the extraction symlink regression tests on Ubuntu and Windows CI (run `52317525488`). The tests cover symlink roots, dangling symlink roots, and a symlinked parent. This confirms rejection of those pre-existing link cases only. It does not solve filesystem race conditions or establish junction/reparse-point safety. A separate extraction-safety review will examine TOCTOU behavior and platform-specific directory-handle support.

- Audit all untrusted lengths, counts, integer conversions, and offset arithmetic.
- Enforce the format's record-count limit and conservative local resource ceilings before expensive work or allocation.
- Add parser mutation tests and fuzz targets for header, record, manifest, footer, and compressed payload parsing.
- Review path validation, extraction publication, symlink/TOCTOU behavior, and cross-platform filesystem semantics.
- Ensure archive creation detects source changes and does not follow links or special files.
- Document each accepted limitation and test it on actual target platforms.

Files expected to change: `src/nxc/format.py`, `src/nxc/archive.py`, `src/nxc/zstd_codec.py`, `tests/`, `docs/cli.md`, and `docs/threat-model.md`. The exact list will be recorded before that implementation batch.

### Workstream 3: Cross-platform and performance validation

**Status: Planned, follows safety hardening**

- [x] Review hosted CI results for Linux and Windows; current parser-hardening batch passed both.
- [ ] macOS hosted validation is deferred because the runner remained queued; do not claim macOS support until a macOS run completes.
- Run the headless CLI in Android Termux on a real supported device.
- Measure creation, verification, extraction, peak memory, and KDF latency on representative desktop and Android hardware.
- Establish CPU-only baseline before considering SIMD or optional compression acceleration.
- Do not add a GPU cryptography path. GPU is not required for password hashing or encryption.

### Workstream 4: Security review and format stabilization

**Status: Planned, after conformance and platform work**

- Complete parser fuzzing and implementation security review.
- Obtain independent review of the cryptographic construction and implementation.
- Resolve critical and high-severity findings.
- Freeze a versioned interoperability specification only after byte-exact fixtures and platform conformance are demonstrated.
- Keep the project experimental until the release gate is satisfied.

## Historical milestones

The following headings are retained as historical records. They are not a schedule for creating further Alpha version names.

### Alpha 0.01: Repository and design foundation

- [x] Initialize project documentation.
- [x] Record initial cryptographic architecture.
- [x] Record threat model and security invariants.
- [x] Draft logical archive structure.
- [x] Supersede the initial structural draft with a byte-level candidate specification.

### Alpha 0.02: Specification hardening

- [x] Publish candidate fixed-header layout, field widths, and byte order.
- [x] Define candidate master-key wrapping AAD byte-for-byte.
- [x] Define record framing, record types, sequence rules, and parser limits.
- [x] Define candidate canonical manifest and footer schemas.
- [x] Define nonce generation and per-key record-count limit.
- [x] Define initial KDF profile and reader resource ceilings.
- [x] Define path normalization and extraction safety requirements.
- [ ] Independently review every byte offset, AAD input, and length calculation.
- [x] Finalize candidate JSON integer constraints, Unicode version, and platform path-collision rules.
- [x] Finalize candidate Zstandard framing/window limits; LZMA2 remains deferred.
- [ ] Decide metadata/index scalability for large archives and constrained devices.
- [ ] Define crash durability and atomic replacement behavior per supported platform.
- [ ] Independently reproduce positive and negative byte-level test vectors.
- [ ] Review the complete candidate against the threat model and resolve findings.

**Historical exit status:** Candidate specification work is substantially documented but not frozen. Independent conformance and security review remain open.

### Alpha 0.03: Cryptographic prototype

- [x] Select maintained library bindings for Argon2id, HKDF-SHA-512, and XChaCha20-Poly1305.
- [x] Implement password-to-KEK derivation.
- [x] Implement master-key generation and wrapping.
- [x] Implement domain-separated key derivation.
- [ ] Complete independently reproduced known-answer tests.
- [ ] Complete secret-handling and error-path review.

No custom cryptographic primitive is permitted.

### Alpha 0.04: Container core

- [x] Implement bounded header parser.
- [x] Implement encrypted record writer and reader.
- [x] Implement encrypted manifest and authenticated footer.
- [x] Implement corruption and truncation detection.
- [ ] Add parser fuzzing and mutation tests.

### Alpha 0.05: Compression integration

- [x] Integrate Zstandard.
- [ ] Integrate LZMA2 only if its v1 framing profile is approved.
- [x] Add chunked processing.
- [x] Enforce initial decompression resource limits.
- [x] Verify authenticate-before-decompress behavior in the implementation.

### Alpha 0.06: Archive operations

- [x] Create archives.
- [x] List files only after successful metadata authentication.
- [x] Extract files and directories.
- [x] Support temporary-file publication and refuse implicit overwrite.
- [ ] Password rewrapping is outside the current v1 scope.

### Alpha 0.07: Platform and performance work

- [x] Establish a CPU-only implementation path.
- [ ] Add SIMD and multithreaded paths only where beneficial and safe.
- [ ] Benchmark representative desktop and Android devices.
- [ ] Evaluate optional GPU compression backends after CPU baselines.
- [ ] Verify cross-platform interoperability.

### Alpha 0.08: Password rotation proposal (superseded)

- [x] Drafted password rotation as master-key rewrapping.
- [x] Drafted crash-safe replacement behavior.

**Disposition:** Superseded. Password rotation is not required for NXC v1. Alpha 0.09 restored record AAD to bind the complete 68-byte fixed-header prefix and defined per-operation password entry instead.

### Alpha 0.09: Per-operation password authentication

- [x] Require explicit password entry for every separate archive-access operation, including inspection/listing and extraction.
- [x] Clarify that the password may be re-entered and is not cryptographically single-use.
- [x] Prohibit persistent password/key storage and automatic unlock caching.
- [x] Define short-lived secret handling and best-effort cleanup without claiming guaranteed RAM erasure.
- [x] Remove password rotation from the NXC v1 feature requirements.
- [x] Restore record AAD to the complete fixed-header prefix (bytes 0–67) plus the complete record header.

### Alpha 0.10: Executable command-line prototype

- [x] Add a Python package with a portable `nxc` command-line entry point and pinned dependencies.
- [x] Implement archive creation with per-file chunking, stored/Zstandard compression, fresh keys/nonces, and authenticated record writing.
- [x] Implement bounded archive scanning, password unlock, authenticated manifest/footer validation, and integrity verification.
- [x] Implement archive listing only after successful authentication.
- [x] Implement safe extraction with traversal/collision checks, temporary files, and no implicit overwrite.
- [x] Require no-echo password entry for each operation; never accept password command-line arguments or persist secrets.
- [x] Add initial headless tests and CI configuration.

**Historical test status:** 10 tests passed in the available Linux environment. Hosted CI and Android Termux results remain unverified. The implementation remains experimental pending independent vector reproduction, parser hardening, and platform validation.

## Release gate

NXC must not be described as production-secure until the complete construction and implementation have passed independent review, parser testing, cross-platform validation, and the project has a documented security response process.
