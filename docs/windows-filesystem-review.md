# Windows Handle-Relative Filesystem Review

**Status:** research and design direction only. No Windows handle-relative implementation has been merged. Current Windows source, archive-output, and extraction paths remain path-based with static reparse-point checks and are vulnerable to concurrent replacement.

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
6. Publish by renaming the temporary file relative to the same parent handle using `SetFileInformationByHandle(FileRenameInfo)` and a `FILE_RENAME_INFO` whose `RootDirectory` is the parent handle and whose `ReplaceIfExists` is false. The documented behavior is to fail if the target name already exists.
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
- Add a Windows-only helper module with safe handle ownership and close semantics.
- Open a temporary directory from a volume-root handle, then open a child directory relative to its handle.
- Create a junction/symlink under the parent and prove the child open returns a reparse handle that is rejected before traversal.
- Replace a pathname after opening the parent and prove relative creation/rename remains anchored to the original handle.
- Verify no-overwrite rename behavior when the target already exists.
- Test error translation and handle cleanup on every failure path.
- Run these tests on Windows CI before changing the archive implementation.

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
