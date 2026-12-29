# Continuation / Handoff Notes

**Purpose:** allow a future maintainer or assistant session to resume NXC development without relying on prior chat history. This file is a durable project handoff, not a substitute for inspecting the current branch and CI.

**Repository:** https://github.com/dhanzwh/NexaChainHash  
**Default branch:** main  
**Last reviewed implementation commit:** 5c34fdc74289fe6dd351bdb80d97977f707158d9  
**Project state:** experimental Python CLI and candidate encrypted archive format; not production-secure, not independently audited, and not frozen.

## Start here next session

1. Inspect the current main SHA and latest GitHub Actions runs. This note can become stale.
2. Read the development roadmap, threat model, architecture, format specification, and CLI guide.
3. Inspect the implementation and tests for the task before editing. Do not assume the previous chat or this handoff is more authoritative than current code.
4. Continue the active queue below. Do not ask the owner to repeat repository context already recorded here.

## Platform scope

- **In scope:** Ubuntu/Linux and Windows. CI matrix is ubuntu-latest and windows-latest.
- **macOS:** explicitly abandoned/out of scope. Do not restore macOS CI, add macOS-specific development tasks, or claim compatibility/support.
- **Android Termux:** a future real-device validation target only. No real-device test has been completed.
- Do not infer support for a platform merely because the Python code is nominally portable.

## Architecture snapshot

NXC is a password-protected chunked archive/CLI using:
- Argon2id for password-based key derivation.
- HKDF-SHA-512 for key separation.
- XChaCha20-Poly1305 for authenticated encryption.
- Zstandard compression when a frame is strictly smaller than the plaintext; otherwise the chunk is stored.
- 4 MiB target chunks, with bounded payload/window/output profiles.
- Encrypted manifest metadata and authenticated completion/footer structure.

Important implementation locations:
- src/nxc/archive.py: archive creation, scanning, validation, extraction, filesystem operations.
- src/nxc/format.py: binary header/record framing and canonical manifest primitives.
- src/nxc/crypto.py: cryptographic library wrappers.
- src/nxc/zstd_codec.py: bounded Zstandard handling.
- src/nxc/cli.py: CLI interface.
- tests/test_archive.py, tests/test_vectors.py, tests/test_zstd_codec.py: primary regression/conformance tests.
- tests/fuzz/: Atheris parser/manifest and Zstandard fuzz targets plus seed corpora.
- reference/go/: independent Go reference implementation and complete-archive fixture verification.
- .github/workflows/ci.yml: Ubuntu/Windows test matrix and Ubuntu fuzz-smoke job.

## Current verified security/engineering state

### Filesystem handling
- POSIX source enumeration uses directory descriptors and no-follow child traversal; regular files are opened with no-follow semantics and checked against captured identity (device, inode, size, mode, mtime, ctime) before/after reads. This is not an immutable snapshot.
- POSIX archive output is created and published relative to an opened parent directory descriptor. It uses an exclusive no-follow temporary file and no-overwrite hard-link publication, then checks the named parent identity.
- POSIX extraction traverses through opened directory descriptors, creates same-directory temporary files, fsyncs file contents, and publishes each file with no-overwrite hard-link semantics.
- POSIX extraction checks at operation checkpoints that the destination-root path still identifies the directory opened at the start. A root replacement is detected, but a detached directory may still receive an in-flight file before the next check.
- Windows source, output, and extraction handling remains path-based with static reparse-point/junction checks. Concurrent replacement remains possible.
- Extraction is atomic per file, not transactional across the entire archive. Earlier files can remain if a later file fails.
- Existing targets are not overwritten. Symlinks and special files are not restored. Ownership is not restored; only ordinary 0777 permission bits are considered.
- POSIX directory fsync is now implemented for archive-output publication, extraction directory creation, file publication, and restored directory metadata. Extracted file data and metadata are fsynced before publication. A directory-fsync failure aborts the operation with an ArchiveError; an extraction may already have published earlier files, so inspect the destination after any failed operation. This improves crash durability but is not a universal power-loss guarantee. Windows remains path-based and does not have equivalent directory-handle durability.

### Resource and parser limits
Current local ceilings include 512 MiB Argon2 memory, 64 MiB manifest, 250,000 entries, 262,144 DATA records, and 1 TiB aggregate plaintext and DATA payload. Zstandard window/output is capped at 16 MiB. Keep writer and reader limits aligned.

### Tests and CI
Last verified full code CI run:
- [Run 52443944378](https://github.com/dhanzwh/NexaChainHash/actions/runs/52443944378), code commit b202a39.
- Ubuntu: **83 passed, 4 skipped**.
- Windows: **76 passed, 11 skipped**.
- Independent Go reference tests passed on both platforms; go mod tidy checksum drift check passed.
- Ubuntu fuzz smoke: **130,333 parser/manifest iterations** and **1,801,809 Zstandard iterations**, no reported crash. This is a 10-second-per-target smoke run, not sustained fuzzing.
- Fuzz corpus artifact was uploaded with 30-day retention.
- Documentation-only head 966eab50ad1286ba95daad0d1e82d67fb85383c9 subsequently passed CI run [52444406386](https://github.com/dhanzwh/NexaChainHash/actions/runs/52444406386). The code test counts above come from run 52443944378.

Do not use those numbers as proof of security. Re-check live Actions before reporting current status.

## Next work, in priority order

1. **Windows handle-relative traversal:** investigate native Windows handle APIs/reparse-point semantics. Python dir_fd is not a portable substitute. If robust implementation is not practical, decide and document a conservative fail-closed policy for unsafe or unsupported destinations. investigate native Windows handle APIs/reparse-point semantics. Python dir_fd is not a portable substitute. If robust implementation is not practical, decide and document a conservative fail-closed policy for unsafe or unsupported destinations.
2. **Crash cleanup/recovery:** define how stale .nxc-*.tmp and .nxc-extract-*.tmp files are handled without deleting files not owned by the current operation.
3. **Parser/decompression review:** audit all untrusted lengths, offsets, counts, integer conversions, and arithmetic; expand fuzzing to full record scanning and authenticated footer validation.
4. **Sustained fuzzing:** run hours-long campaigns, triage findings, minimize crashes, and preserve a durable regression corpus beyond ephemeral 30-day artifacts.
5. **Independent spec/security review:** compare every field, offset, AAD input, nonce rule, and length calculation against implementation and vectors before freezing anything.
6. **Android Termux:** validate native-library loading and filesystem semantics on a real device when available; do not claim this from desktop CI.

## Development workflow constraints

- The owner expects direct, autonomous, incremental commits to main when explicitly requested, not a list of suggestions. Make multiple coherent commits when useful.
- Current tool access may be GitHub REST/API operations only, without a local shell or actual test execution. If so, make commits through GitHub Git objects with a fresh main SHA and expected-SHA update; use Actions for actual test execution. Never claim local tests were run when they were not.
- For each commit: fetch current branch ref and base tree; create blobs; create a tree based on the fetched tree; create a commit with the exact parent; update main using expected-SHA protection. If the expected SHA check fails, re-fetch and reconcile rather than force-pushing.
- Prefer implementation commit, then tests/docs/changelog commit. Keep roadmap statuses honest: planned / in progress / completed / blocked.
- When a CI run is queued or in progress, say so. Only mark a task complete after relevant tests pass.
- Do not invent test outcomes, repository files, links, or release state.

## Session handoff maintenance

Whenever a material change lands, update this file with:
- new verified main SHA;
- implementation and documentation commit IDs;
- latest relevant CI run URL and exact test counts;
- fuzz metrics and artifact retention, if applicable;
- completed work, remaining limitations, and the next concrete action.

Keep this file concise enough to scan, but detailed enough that a new session can continue without the old conversation.
