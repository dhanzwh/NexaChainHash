# NXC

**NexaChainHash** is the working name of a cross-platform encrypted archive format using the `.nxc` extension.

> **Development status:** Experimental executable CLI prototype against an unfrozen v1 candidate  
> **Security status:** Not independently audited. Do not use for real secrets or irreplaceable data.

NXC combines chunk-based compression with password-based authenticated encryption. The current CLI is headless and CPU-only. GPU acceleration is not implemented.

## Project goals

- Cross-platform archive creation, inspection, verification, and extraction.
- Argon2id password derivation, HKDF-SHA-512 key separation, and XChaCha20-Poly1305 authenticated encryption.
- Encrypted filenames, hierarchy, sizes, timestamps, attributes, and chunk mappings.
- Bounded chunk processing and authenticate-before-decompress behavior.
- Explicit password entry for every separate archive operation.
- Command-line testing across Windows and Linux; Android Termux remains a planned device-validation target.

## Current design

| Area | Candidate |
|---|---|
| Password KDF | Argon2id, 256 MiB, 3 passes, 4 lanes |
| Master key | Fresh random 256-bit key per archive |
| Key derivation | HKDF-SHA-512 |
| Authenticated encryption | XChaCha20-Poly1305 |
| Record nonce | Fresh 192-bit CSPRNG nonce |
| Compression | Zstandard frame or stored chunk |
| Chunk target | 4 MiB; 16 MiB maximum uncompressed |
| GPU | Not implemented; CPU-only path |

These are candidate design choices, not proof of security. The binary format is not frozen.

## Current CLI implementation

The repository now contains an experimental Python CLI:

- `nxc create`: create an encrypted archive.
- `nxc list`: authenticate and list protected metadata.
- `nxc verify`: authenticate metadata and every DATA chunk.
- `nxc extract`: extract authenticated files with per-file temporary staging and no-overwrite publication.

See [CLI installation and usage](docs/cli.md). The CLI prompts without echo for each operation and does not accept passwords through command-line arguments or save credentials. Python 3.13+ with Unicode 15.1.0 data, `argon2-cffi` 25.1.0, and native libsodium/libzstd libraries are required.

The current GitHub Actions matrix runs on Ubuntu and Windows. The latest completed full test run ([CI run 52448625900](https://github.com/dhanzwh/NexaChainHash/actions/runs/52448625900), implementation commit `14e3c85`) passed on both platforms: Ubuntu reported 97 Python tests passed and 18 skipped; Windows reported 101 passed and 14 skipped. The independent Go reference tests passed on both platforms, and the committed Go checksum file remained unchanged after `go mod tidy`. This run covers POSIX source enumeration, archive-output and extraction parent-swap defenses, extraction destination-root replacement detection, directory-fsync ordering and failure handling, strict writer-side header and record packing, Windows handle-relative directory-open proof-of-concept tests, Windows junction checks, resource ceilings, source metadata-change detection, per-file extraction atomicity, and strict Zstandard payload sizing. The Ubuntu fuzz-smoke job completed 160,760 framing/manifest iterations, 170,432 full record-scanner iterations, and 2,201,584 Zstandard iterations without a reported crash; the scanner target uses deterministic cryptographic stubs and does not fuzz AEAD implementation. Its generated corpus was retained as a 30-day artifact. macOS is out of scope for current development, with no compatibility or support claim. Android Termux has not yet been tested on a real device.

## Security and compatibility status

The implementation is experimental. Primitive, record, and complete-archive fixtures have been independently reproduced by the Go reference suite on Ubuntu and Windows. This is conformance evidence, not an independent security review. A bounded Atheris smoke campaign runs in Ubuntu CI for 10 seconds per target. Run `52452990266` completed 151,042 framing/manifest iterations, 166,114 full record-scanner iterations, and 2,152,296 Zstandard iterations without a reported crash; generated corpora are retained as a 30-day workflow artifact. The full scanner target stubs KDF/AEAD operations to reach record and footer structure validation, so it is not cryptographic fuzzing. Sustained fuzzing and broader decompression/filesystem adversarial review remain outstanding. POSIX directory-handle operations narrow pathname races, and extraction checks that the destination-root path still identifies its opened directory at operation checkpoints. These checks are not a complete race-free sandbox. POSIX archive and extraction directory-entry changes now use directory fsync, and extracted file data/metadata are synced before publication; this improves crash durability but is not a universal power-loss guarantee. Windows source, output, and extraction traversal remains path-based; static reparse-point checks do not prevent concurrent replacement and equivalent directory-handle durability is not implemented. An isolated NtCreateFile proof of concept in src/nxc/windows_fs.py now walks existing absolute local-drive paths from the volume root, opens each component relative to its parent handle, rejects reparse points, supports relative directory/file creation, writes and flushes staged file data by handle, and publishes with a no-overwrite same-parent hard link. It is not yet used by archive operations; UNC and volume-GUID paths are rejected. Native-library behavior and filesystem publication semantics still require platform-specific validation.

Do not use this experimental build to protect sensitive data. No implementation can protect plaintext or keys from a sufficiently privileged attacker controlling the device while unlocked. Argon2id increases the cost of offline guessing but does not make weak passwords safe. Secret-memory cleanup is best-effort, not guaranteed.

## Documentation

- [Continuation and maintainer handoff](docs/continuation.md)
- [Windows handle-relative filesystem design](docs/windows-filesystem-review.md)
- [Repository agent guide](AGENTS.md)
- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [NXC v1 format specification](docs/format-v1-spec.md)
- [CLI installation and usage](docs/cli.md)
- [Test-vector plan and requirements](docs/test-vectors.md)
- [Initial deterministic test vectors](docs/test-vectors-v1.md)
- [Historical structural draft](docs/format-v1-draft.md)
- [Roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Development principles

1. Use established, reviewed cryptographic primitives. Never invent a cipher or password hash.
2. Authenticate encrypted data before decompression or file output.
3. Validate untrusted lengths and KDF parameters before expensive work or allocation.
4. Fail closed on malformed, unsupported, or unauthenticated input.
5. Keep tests headless and command-line driven.
6. Report actual platform test results. Never claim cross-platform compatibility from CI configuration alone.
7. Validate record fields on both packing and parsing paths; malformed writer inputs must raise controlled format errors.
8. Do not claim security properties that have not been demonstrated and independently reviewed.

## Repository access and licensing

This repository is currently private and intended for the project owners and collaborators only. **No license has been granted.** No LICENSE file is present, and no permission to redistribute, publish, sublicense, or reuse the source or documentation should be inferred.

A license and public-source policy will be considered later, when the implementation is mature and the maintainers decide whether and how to publish it. Repository privacy is an access-control setting, not a substitute for a license.
