# Windows Handle-Relative Filesystem Review

**Status:** isolated proof of concept exists; no Windows handle-relative implementation has been integrated into archive operations. Current Windows source, archive-output, and extraction paths remain path-based with static reparse-point checks and are vulnerable to concurrent replacement. The isolated POC now includes relative create and same-parent hard-link publication but is not integrated.

## Why a native handle path is required

Python documents that its `os.supports_dir_fd` operations work only on Unix; none of the `dir_fd` variants work on Windows. The existing POSIX design therefore cannot be ported by simply passing directory handles to `os.open`, `os.stat`, or `os.unlink`.

Reference: [Python os module, supports_dir_fd](https://docs.python.org/3/library/os.html#os.supports_dir_fd).

## Candidate Windows API chain

Microsoft documents a viable low-level handle-relative model:

1. Open a trusted volume/share root and retain its directory handle.
2. Open one path component at a time relative to the current directory handle with `NtCreateFile`. Its `OBJECT_ATTRIBUTES.RootDirectory` field accepts a previously opened directory handle; `ObjectName` is then interpreted relative to that directory.
3. Use `FILE_OPEN_REPARSE_POINT` when opening each component so normal reparse-point processing is bypassed for that component. Query the returned handle using `GetFileInformationByHandleEx(FileAttributeTagInfo)`; reject any object whose attributes include `FILE_ATTRIBUTE_REPARSE_POINT`. Only a verified ordinary directory handle may become the next `RootDirectory`.
4. Require directory objects to be opened with directory-only create options and file leaves with non-directory options. Do not pass a multi-component untrusted path in a single relative-open call.
5. Create extraction temporary files relative to the verified parent handle. Write through the returned file handle and flush file data before publication.
6. For same-parent publication, create a hard link with `NtSetInformationFile(FileLinkInformation)` using `ReplaceIfExists = false` and `RootDirectory = NULL` (the staged file and final link are in the same directory). Then mark the temporary name for deletion through the open handle with `SetFileInformationByHandle(FileDispositionInfo)`. `FileLinkInformation` is documented as an NTFS hard-link operation; unsupported filesystems must fail closed. A future cross-directory link would require a verified target directory handle in `RootDirectory`.
7. Apply file metadata through the open file handle where supported. Clean up temporary files by handle, not by reconstructing an absolute path.

Relevant Microsoft references:
- [NtCreateFile](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile): documents the `RootDirectory` handle-relative lookup and `FILE_OPEN_REPARSE_POINT`.
- [Reparse points](https://learn.microsoft.com/en-us/windows/win32/fileio/reparse-points): explains reparse-point behavior and filesystem filter involvement.
- [GetFileInformationByHandleEx](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileinformationbyhandleex).
- [FILE_ATTRIBUTE_TAG_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_attribute_tag_info): returns file attributes and reparse tag for a handle.
- [SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle).
- [FILE_RENAME_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_rename_info): supports a relative target directory handle and no-replace behavior.

## Important implementation hazards

- `NtCreateFile` is a low-level NT native API. Calling it from Python requires exact ctypes layouts for `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, handle types, alignment, and NTSTATUS conversion. A structure-layout mistake can corrupt memory or mis-handle security failures. Prefer a small audited native helper if ctypes becomes too fragile.
- A directory opened with `FILE_OPEN_REPARSE_POINT` may itself be a reparse point. It must be inspected and rejected before it is reused as a root directory handle.
- Reparse points are extensible and may be implemented by filesystem filters. Reject all reparse-point attributes, not only the known symlink/junction tags, unless a later format policy explicitly supports a particular type.
- A handle-relative walk prevents a later path lookup from silently redirecting an operation to a replacement path. It does not stop an attacker from renaming an already-open directory elsewhere. Keep root-identity checks and document that a detached directory can receive in-flight writes.
- The initial root must itself be reached safely. The implementation should begin at a verified volume root and walk every component, rather than opening the complete destination path in one call. UNC/network paths require a separately designed root-opening and share-semantics policy; do not silently assume local-volume behavior.
- Handle-based directory enumeration is also required for race-resistant Windows source traversal. A path-based `os.walk` followed by handle-relative opens is not a complete source snapshot.
- `FlushFileBuffers` documents flushing buffered file data. Do not infer that it provides POSIX-equivalent directory-entry fsync or universal power-loss durability.
- Filesystem support, access masks, share modes, antivirus/filter drivers, reparse-point types, and Windows versions can affect behavior. Unsupported cases must fail closed rather than fall back silently to path-based traversal when the caller requested the stronger mode.

## Implementation plan

### Stage A: isolated proof of concept
- [x] Add a Windows-only helper module with explicit handle ownership and close semantics.
- [x] Open an existing child directory relative to a retained parent handle.
- [x] Inspect the opened handle with FileAttributeTagInfo and reject a junction/reparse point before it can be reused as a parent.
- [x] Validate single-component names and idempotent handle close.
- [x] Run these tests on Windows CI (run 52448625900).
- [ ] Open the initial destination from a verified volume/share root and walk every ancestor by handle.
- [x] Replace a pathname after opening a component and prove subsequent relative directory/file operations remain anchored to the original handle (Windows CI run 52451610503).
- [x] Implement relative directory/file creation and no-overwrite same-parent hard-link publication; mark the staged name for deletion by handle.
- [x] Write staged file bytes through the file handle with partial-write handling and flush via FlushFileBuffers; tests cover multi-megabyte data and empty files (Windows CI run 52452990266).
- [x] Verify root-path replacement does not redirect relative directory creation or file publication.
- [ ] Complete cleanup/error translation review for every failure path; no-overwrite collision and disposition failure are covered, but filesystem-specific behavior and additional injected native failures remain to be tested.
- [ ] Add a policy/test matrix for NTFS versus filesystems without hard-link support.

### Stage B: extraction
- Replace Windows path-based extraction traversal and publication with the helper.
- Preserve per-file temporary staging, no-overwrite publication, metadata policy, and partial-archive semantics.
- Add deterministic parent/root replacement tests.

### Stage C: archive creation
- Add handle-relative source directory enumeration and child opening.
- Compare opened child identity to enumeration identity and check identity before/after reads.
- Publish the output archive relative to an opened parent handle with no-overwrite rename.

### Stage D: support policy
- Define support for local NTFS/ReFS, removable FAT/exFAT, and UNC/network shares based on actual tests.
- Reject unsupported filesystems and API failures in the strong traversal path. Do not quietly downgrade to path-based operations.
- Document the remaining rename-of-open-directory race and Windows durability limitations.

## Current decision

Keep the existing Windows path-based implementation for compatibility while its race limitation remains explicit. Do not claim it is race-safe. The next implementation task is Stage A, not a wholesale rewrite. If Stage A cannot be tested and reviewed adequately, keep Windows concurrent-replacement protection marked as unresolved and consider a documented fail-closed mode.
