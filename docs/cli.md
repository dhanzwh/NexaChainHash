# NXC CLI

**Status:** Experimental prototype. The v1 format is not frozen. Do not use this build to protect real secrets or irreplaceable data.

## Requirements

- Python 3.13 or newer with a Unicode database version of exactly 15.1.0.
- `argon2-cffi` 25.1.0.
- Native `libsodium` and `libzstd` shared libraries discoverable by the operating system loader.

Install native libraries first:

- Debian/Ubuntu: `sudo apt install libsodium23 libzstd1`
- Android Termux: `pkg install python libsodium zstd`
- Windows: install compatible libsodium and Zstandard DLLs and make their directory available on `PATH`.

Then install NXC from a checkout:

```sh
python -m pip install .
nxc --help
```

## Commands

```sh
nxc create backup.nxc ./folder ./notes.txt
nxc list backup.nxc
nxc verify backup.nxc
nxc extract backup.nxc ./restored
```

Each invocation prompts for the password without echo. Creation asks for confirmation. Passwords are not accepted as command-line arguments and are not stored by the program. Enter the password again for each separate operation.

`list` authenticates the wrapped master key, MANIFEST, and FOOTER before displaying names. `verify` additionally authenticates every DATA chunk and validates decompression. `extract` authenticates metadata and each DATA chunk before publishing that file from a same-directory temporary file. Existing output paths are not overwritten. Extraction is atomic per file, not per archive: if a later file fails authentication or the filesystem reports an error, files published earlier in the operation may remain in the destination. Inspect the destination after any failed extraction.

## Current implementation profile

New archives use Argon2id with 256 MiB, 3 passes, and 4 lanes; a fresh 32-byte master key; HKDF-SHA-512; XChaCha20-Poly1305; and 4 MiB chunks. Each chunk is independently compressed with Zstandard when the resulting frame is smaller and fits the candidate payload limit. Otherwise it is stored without compression.

The current implementation uses the host Python Unicode database and refuses to run unless it reports Unicode 15.1.0. Path case-folding uses Python's Unicode 15.1.0 `str.casefold()` implementation. This runtime dependency must be kept explicit in deployment and conformance testing.

## Known limitations

- This is a first executable prototype, not a frozen or independently audited format implementation.
- The primitive, wrapped-header, DATA-record, and complete deterministic archive fixture have been independently reproduced by the Go reference harness in Ubuntu and Windows CI. This is conformance evidence, not a security audit or format freeze.
- The parser and writer have local ceilings of 262,144 DATA records, 250,000 manifest entries, 512 MiB Argon2 memory, and 1 TiB aggregate plaintext and DATA-payload bytes, in addition to format limits. Archive scanning checks both totals before any verify/extract pass; creation checks the input budget before writing and again as bytes are read. Optional Atheris targets exercise header/record/JSON parsing, authenticated-manifest schema validation, and bounded Zstandard frame decoding. Ubuntu CI runs each target for a 10-second smoke campaign and retains the generated corpus as a 30-day artifact; this is not a sustained security fuzz campaign.
- Native library discovery and filesystem publication behavior need testing on each target OS. Ubuntu and Windows CI cover the current test matrix; macOS is out of scope for current development and Termux is not yet verified on a real device.
- On POSIX, archive creation enumerates source directories through directory descriptors and opens regular files with no-follow semantics. Device, inode, size, mode, modification time, and change time are checked against the enumeration snapshot and checked again after reading. Windows source traversal remains path-based with static reparse-point checks; concurrent replacement is still possible.
- Secret cleanup is best-effort. Python immutable objects, native library copies, swap, crash dumps, and runtime internals prevent guaranteed RAM erasure.
- Extraction uses same-directory temporary files and hard-link publication to avoid overwriting an existing target. Filesystems without hard-link support may reject extraction. Publication is atomic per file, not a transaction across the entire archive; earlier files may remain if a later file fails.
- On POSIX, extraction traverses and publishes through opened directory descriptors with no-follow operations. It also checks at operation checkpoints that the destination-root path still identifies the directory opened at the start, aborting if a replacement is observed. Directory entries and restored directory metadata are fsynced, and extracted file contents plus metadata are fsynced before publication. If directory fsync is unsupported or fails, the operation aborts; files already published earlier in the extraction may remain. Controlled parent- and root-swap regression tests check that replacing a pathname after its directory has been opened does not redirect output to the replacement symlink. This narrows a class of path-redirection races but is not a complete race-free sandbox against every concurrent filesystem actor. On POSIX, archive output is also created and published relative to an opened parent directory descriptor; temporary files use exclusive no-follow creation, the final hard link does not overwrite an existing path, and the parent path identity is checked again before returning. On Windows, extraction and archive output remain path-based; preflight checks reject existing symlinks and reparse points (including junctions), but a concurrent replacement can still race those checks. Equivalent directory-handle fsync durability is not implemented on Windows. Use source and destination directories not writable by untrusted local processes. Windows handle-relative traversal remains under investigation.
- Directory/file metadata restoration is limited by host filesystem semantics. Only ordinary permission bits (0777) are stored/restored; setuid, setgid, and sticky bits are stripped/rejected. Ownership is not restored. Special files, symlinks, hard links, sparse files, and alternate data streams are unsupported.
- No GPU backend is implemented. CPU operation is the only current path.

## Test profile

The automated unit tests use a reduced 64 MiB, 2-pass, 1-lane KDF profile to keep test runs practical. This profile is for tests only. The CLI writer always uses the 256 MiB, 3-pass, 4-lane candidate profile.
