# Development Roadmap

This is the authoritative task tracker. It separates verified work from active engineering, later validation, and deferred scope. A checkbox is marked complete only when the implementation or review exists and its stated evidence has been checked. No new Alpha/version labels will be created.

## Current project state

**Overall status:** Experimental CLI and candidate archive format. Not production-secure, not independently audited, and not frozen.

**Latest completed full test evidence:** run `52452990266` (implementation commit `630fe05`) passed on Ubuntu and Windows. Ubuntu: 97 Python tests passed, 30 skipped. Windows: 113 passed, 14 skipped. The independent Go reference tests passed on both platforms, and `go mod tidy` left the committed `go.mod`/`go.sum` unchanged. This run covers POSIX source/output parent-swap defenses, extraction destination-root replacement detection, directory-fsync ordering and failure handling, strict writer-side header and record packing, Windows local-drive handle-relative traversal from the volume root, reparse-point rejection, root-path swap resistance, no-overwrite same-parent hard-link publication, temporary-name disposition failure handling, no-overwrite directory/file creation, and handle-based staged writes plus FlushFileBuffers, Windows source/output junction checks, source replacement and metadata-change tests, Zstandard frame/window validation and strict compression-size validation, writer-side aggregate input-budget checks, streamed POSIX source enumeration, source-entry memory bounds, and per-file extraction atomicity. The Ubuntu fuzz-smoke job completed 151,042 framing/manifest iterations, 166,114 full record-scanner iterations, and 2,152,296 Zstandard iterations without a reported crash; the generated corpus is retained as a 30-day artifact. The record-scanner target stubs KDF/AEAD and exercises structural scan and footer consistency only.
- macOS: out of scope for current development; no compatibility or support claim.
- Android Termux: not yet tested on a real device.

## Completed work

### Archive format and independent conformance
- [x] Candidate fixed-header, record, manifest, and footer structures are documented.
- [x] Argon2id, HKDF-SHA-512, and XChaCha20-Poly1305 implementation is integrated using established libraries.
- [x] Deterministic primitive, record, and complete-archive fixtures are present.
- [x] Independent Go reference implementation reproduces the documented primitive and archive fixture values.
- [x] Positive and negative conformance tests cover tampering, truncation, canonical JSON, record ordering, duplicate metadata, and authenticated footer inconsistencies.
- [x] Linux and Windows CI run the Python suite and independent Go reference suite successfully.

### Parser and resource hardening
- [x] Validate KDF parameters before expensive derivation and on header read/write.
- [x] Enforce exact integer types for chunk indices and bound decimal-string lengths before conversion.
- [x] Validate writer-side record fields before binary packing, reusing parser structural rules so invalid kinds, codecs, lengths, IDs, nonces, and integer representations fail with FormatError. Verified on Ubuntu and Windows in run `52446007194`.
- [x] Validate header writer bytes-like fields, exact lengths, and binary packing errors; preserve bytes-like inputs while returning canonical bytes. Verified on Ubuntu and Windows in run `52446492129`.
- [x] Reject excessive JSON nesting before recursive decoding.
- [x] Normalize malformed Unicode/parser inputs into controlled format errors.
- [x] Add a standalone Atheris fuzz target for header, record, and canonical JSON parsing.
- [x] Enforce current record-count (262,144), manifest-entry (250,000), KDF (512 MiB), and aggregate plaintext/DATA-payload (1 TiB each) resource ceilings.

### Current extraction preflight checks
- [x] Reject an existing symlink destination root, including a dangling symlink.
- [x] Reject pre-existing symlinked parents within the extraction destination.
- [x] Reject symlinked ancestors of a destination that does not yet exist.
- [x] Verify these regression tests on Ubuntu and Windows CI (run 52318954674).

POSIX extraction and archive output publication now use directory descriptors with no-follow traversal; archive creation also enumerates source directories through handles and opens source files without following symlinks. These changes narrow pathname-redirection exposure but do not establish a complete race-free sandbox or immutable source snapshot. Windows remains path-based, with static reparse-point checks that are vulnerable to concurrent replacement.

## Active work queue

### 1. Extraction safety and filesystem semantics
**Status: In progress**

Goal: define and implement a defensible cross-platform extraction boundary without claiming guarantees the platform APIs cannot provide.

- [x] Inspect the extraction algorithm and document explicit per-platform invariants for directory creation and file publication.
- [x] Implement POSIX directory-handle traversal for extraction, source enumeration, and archive-output parent publication using no-follow operations.
- [x] Compare the extraction destination-root path identity with the opened root directory handle at operation checkpoints; abort when a replacement is observed. The controlled root-swap regression passed on Ubuntu in run `52443944378`.
- [x] Add static Windows reparse-point detection using `lstat` file attributes, including junctions, to source-tree, output-parent, destination-root/ancestor, and extraction-parent checks.
- [x] Research Windows handle-relative traversal and document a candidate NtCreateFile / RootDirectory / FILE_OPEN_REPARSE_POINT / handle-relative rename design in [the Windows filesystem review](windows-filesystem-review.md). Python dir_fd is Unix-only.
- [x] Add an isolated Windows proof of concept for opening child directories relative to retained handles, inspecting handle attributes, rejecting reparse points, validating one-component names, and explicit handle cleanup. Windows CI tests passed in run `52448625900`.
- [x] Extend the proof of concept with handle-relative directory/file creation, root-path replacement tests, and no-overwrite same-parent hard-link publication with temporary-name deletion. Windows CI tests passed in run `52450652356`.
- [x] Add open_directory_tree() to walk absolute local-drive paths from the volume root one component at a time, using read/traverse-only intermediate handles and a writable final handle. Reparse-point ancestors are rejected; UNC and volume-GUID paths fail closed. Windows CI tests passed in run `52451610503`.
- [x] Add regression coverage for no-overwrite directory/file creation, hard-link collision behavior, file/directory handle close idempotence, and the partial-publication case where the final link succeeds but temp-name disposition fails. Windows CI run `52452305503` passed.
- [x] Add handle-based staged file writing with partial-write handling and FlushFileBuffers; verify a multi-megabyte write, empty write, and final hard-link publication on Windows CI run `52452990266`. FlushFileBuffers is file-data durability only, not directory-entry durability.
- [ ] Add a filesystem compatibility matrix (NTFS required for the hard-link publication prototype), finish remaining cleanup/error-path review, and integrate the POC into archive operations only after those checks. Static checks remain vulnerable to concurrent path replacement until integration.
- [ ] Decide whether unsupported or insufficiently safe filesystem/platform combinations should fail closed.
- [x] Add and execute Windows CI tests for junctioned destination roots/ancestors, source trees, and archive-output parents (run `52327242498`). Expand coverage to other reparse-point types and dangling targets where feasible.
- [x] Add and execute a controlled POSIX parent-replacement test proving an already-open directory handle does not redirect publication to a newly inserted symlink (assertion correction verified in run `52323860037`).
- [x] Use same-directory temporary files and no-overwrite hard-link publication for POSIX archive output and extraction; tests reject symlinked output parents/leaves and detect a parent swap during archive creation (run `52328705119`).
- [x] Clarify and test the per-file atomicity boundary: a file with a failed DATA authentication is not published, but previously completed files are not rolled back (run `52328269386`).
- [x] Add and verify POSIX directory fsync after directory creation and file publication, file fsync after metadata restoration, and directory fsync after directory metadata changes. Explicit fsync failure handling and ordering tests passed in run `52445203996`. Windows directory durability and crash cleanup remain unresolved.
- [x] Update the threat model and CLI limitations to match demonstrated guarantees only.

**Exit criteria:** no-follow behavior and failure modes are documented per platform; tests demonstrate the claimed boundary; unresolved races remain explicitly out of scope.

### 2. Parser, decompression, and archive-creation review
**Status: In progress**

- [x] Enforce writer-side aggregate byte, entry-count, and DATA-record-count ceilings to match local reader limits.
- [ ] Audit all untrusted lengths, counts, integer conversions, offsets, and arithmetic for overflow and resource-exhaustion paths.
- [x] Review Zstandard frame/window constraints and decompression output limits; enforce the 16 MiB output/window profile.
- [x] Add negative tests for malformed/truncated/trailing Zstandard frames, declared-size mismatch, oversized windows, and output-size limits.
- [ ] Add explicit decompression-bomb CPU/memory tests under a sustained adversarial harness.
- [x] Add fuzz targets for canonical manifest validation and bounded Zstandard decompression.
- [x] Add a full record-scanner fuzz target covering record sequencing, bounded seeking, metadata placement, canonical manifest validation, and footer consistency with KDF/AEAD stubbed. Run `52447387239` completed 24,112 iterations without a reported crash.
- [ ] Add a separate target for authenticated footer/record validation with real AEAD and a reduced-cost deterministic fixture; the structural scanner target does not fuzz cryptographic implementation.
- [x] Run a fixed-budget Atheris smoke campaign in Ubuntu CI (10 seconds per target); run `52447387239` completed 119,299 framing/manifest iterations, 24,112 full record-scanner iterations, and 1,609,519 Zstandard iterations without a reported crash, and retained the generated corpora as a 30-day workflow artifact.
- [ ] Run a sustained fuzz campaign (hours or longer) with triaged findings and long-term regression-corpus preservation.
- [x] Open enumerated regular-file sources with POSIX `O_NOFOLLOW`, verify the opened file identity (device, inode, size, mode, modification time, and change time) against the enumeration snapshot, and reject replacement or mutation detected during reads. Regression tests cover symlink substitution, regular-file replacement, and in-place modification.
- [x] Replace path-based source enumeration with POSIX directory-handle traversal using no-follow opens and identity checks when descending into child directories. Regression coverage includes a controlled directory-to-symlink swap.
- [ ] Review Windows source enumeration and file opening for equivalent handle-relative protections; current checks detect static reparse points but remain path-based.
- [ ] Review residual source-tree races, Windows concurrent replacement, special files, and directory mutation semantics.
- [x] Clean up operation-owned temporary archive files on ordinary exception paths and publish POSIX archive output through the opened parent directory handle.
- [ ] Review crash/power-loss cleanup and the Windows path-based publication fallback. POSIX directory-entry fsync has passed CI, but stale-temp recovery and Windows directory durability remain unresolved.
- [x] Restrict manifest permission metadata to ordinary 0777 bits; reject special permission bits and never restore setuid/setgid/sticky bits.
- [ ] Review secret lifetime, exception paths, and best-effort cleanup without claiming guaranteed memory erasure.

**Exit criteria:** audit findings are tracked, high-risk cases have regression tests, and resource limits are explicit and exercised.

### 3. Specification and durability review
**Status: Planned**

- [ ] Independently review every byte offset, field width, AAD input, nonce rule, and length calculation against the implementation and vectors.
- [ ] Decide metadata/index scalability for large archives and constrained devices.
- [ ] Specify crash durability and atomic publication behavior for supported filesystems and operating systems.
- [ ] Review the complete candidate against the threat model and resolve or explicitly accept findings.
- [ ] Freeze the v1 interoperability specification only after the above work and independent review.

**Exit criteria:** byte-level specification, implementation, and independent fixtures agree; unresolved compatibility and durability behavior is documented.

### 4. Platform and performance validation
**Status: Planned**

- [ ] Run CLI create/list/verify/extract tests on Android Termux on a real device.
- [ ] Benchmark create, verify, extract, peak memory, and KDF latency on representative desktop and Android hardware.
- [ ] Establish reproducible CPU-only performance baselines.
- [ ] Consider SIMD or multithreaded compression only if profiling demonstrates a worthwhile improvement without weakening safety.

**Exit criteria:** reproducible test and benchmark reports exist for each platform being claimed as supported.

## Deferred or out of current scope

- LZMA2: deferred until a separate framing and resource-limit profile is specified.
- GPU cryptography: not planned. Password KDF and authenticated encryption remain CPU/library operations.
- GPU compression: not considered until CPU baselines and a concrete use case justify it.
- Password rewrapping/rotation: not part of the current v1 scope.
- SIMD and multithreaded acceleration: deferred until profiling demonstrates need.
- macOS: out of scope for current development; no CI, compatibility, or support claim.
- Race-free extraction: not yet achieved. Existing path checks are not a sandbox boundary.

## Release gate

NXC must remain experimental until:
1. The byte-level format and implementation have been independently reviewed.
2. Parser, decompression, and filesystem safety work has adequate adversarial coverage.
3. Claimed platforms have actual test evidence.
4. Security-critical findings are resolved or explicitly documented.
5. A security response and vulnerability-reporting process is documented.

A passing CI run is evidence that the tested cases pass. It is not a security audit and does not establish production security.

## Historical notes

Earlier Alpha milestone descriptions are retained in Git history and older project notes. They are not an active task list. Work that is still relevant has been migrated into the active queue above; superseded proposals and unselected features are listed under deferred scope.