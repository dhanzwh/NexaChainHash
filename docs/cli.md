# NXC CLI

**Status:** Experimental prototype. The v1 format is not frozen. Do not use this build to protect real secrets or irreplaceable data.

## Requirements

- Python 3.13 or newer with a Unicode database version of exactly 15.1.0.
- `argon2-cffi` 25.1.0.
- Native `libsodium` and `libzstd` shared libraries discoverable by the operating system loader.

Install native libraries first:

- Debian/Ubuntu: `sudo apt install libsodium23 libzstd1`
- macOS with Homebrew: `brew install libsodium zstd`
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

`list` authenticates the wrapped master key, MANIFEST, and FOOTER before displaying names. `verify` additionally authenticates every DATA chunk and validates decompression. `extract` authenticates metadata and each DATA chunk before writing it to a temporary file. Existing output paths are not overwritten.

## Current implementation profile

New archives use Argon2id with 256 MiB, 3 passes, and 4 lanes; a fresh 32-byte master key; HKDF-SHA-512; XChaCha20-Poly1305; and 4 MiB chunks. Each chunk is independently compressed with Zstandard when the resulting frame is smaller and fits the candidate payload limit. Otherwise it is stored without compression.

The current implementation uses the host Python Unicode database and refuses to run unless it reports Unicode 15.1.0. Path case-folding uses Python's Unicode 15.1.0 `str.casefold()` implementation. This runtime dependency must be kept explicit in deployment and conformance testing.

## Known limitations

- This is a first executable prototype, not a frozen or independently audited format implementation.
- The primitive, wrapped-header, DATA-record, and complete deterministic archive fixture have been independently reproduced by the Go reference harness in Ubuntu and Windows CI. This is conformance evidence, not a security audit or format freeze.
- The parser has a conservative local cap of 1,000,000 records, 512 MiB Argon2 memory, and 1 TiB aggregate extraction size, in addition to format limits.
- Native library discovery and filesystem publication behavior need testing on each target OS. Termux is not yet verified by hosted CI or a device run.
- Secret cleanup is best-effort. Python immutable objects, native library copies, swap, crash dumps, and runtime internals prevent guaranteed RAM erasure.
- Extraction uses same-directory temporary files and hard-link publication to avoid overwriting an existing target. Filesystems without hard-link support may reject extraction.
- Extraction rejects pre-existing symlink destination roots, symlinked parents inside the destination, and symlinked ancestors of a not-yet-created destination. These are path-based preflight checks, not race-free protection against a concurrent hostile process that can modify the destination tree, replace parent directories, or insert symlinks/junctions during the operation. Use a destination directory not writable by untrusted local processes. This limitation is under active review; do not treat the current checks as a sandbox boundary.
- Directory/file metadata restoration is limited by host filesystem semantics. Special files, symlinks, hard links, sparse files, and alternate data streams are unsupported.
- No GPU backend is implemented. CPU operation is the only current path.

## Test profile

The automated unit tests use a reduced 64 MiB, 2-pass, 1-lane KDF profile to keep test runs practical. This profile is for tests only. The CLI writer always uses the 256 MiB, 3-pass, 4-lane candidate profile.
