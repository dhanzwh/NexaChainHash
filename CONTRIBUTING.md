# Contributing

NXC is in an early architecture phase. Contributions should prioritize correctness, clarity, portability, and security.

## Before contributing

- Read the [README](README.md).
- Read the [architecture](docs/architecture.md).
- Read the [threat model](docs/threat-model.md).
- Check the [format specification candidate](docs/format-v1-spec.md) before proposing container behavior.

## Engineering rules

1. Do not implement custom cryptographic primitives.
2. Do not change cryptographic parameters or constructions without documenting the security and compatibility impact.
3. Keep parsing bounded. Validate untrusted lengths and parameters before allocation.
4. Authenticate encrypted data before decompression or publication.
5. Add tests for both successful behavior and failure behavior.
6. Avoid logging passwords, keys, plaintext secrets, or sensitive metadata.
7. Preserve CPU-only functionality when adding acceleration.
8. Document platform-specific assumptions and fallback behavior.
9. Never claim a feature is secure solely because it uses a recognized algorithm.
10. Keep development and conformance tests headless and command-line driven. Plan for Windows, Linux, macOS, and Android Termux; document prerequisites and do not claim platform support without test evidence.
11. Use the Unicode version and path collision rules pinned by the format specification. Do not substitute host-locale case conversion or filesystem normalization for format-defined behavior.
12. Password-rotation tests MUST exercise interruption before temporary-file completion, after file sync, during replacement, and after replacement but before directory sync where the platform exposes that boundary. Verify the original remains valid before publication, temporary files are never auto-promoted, and completed rotation preserves the encrypted record stream byte-for-byte.
13. Test in-place replacement only on platforms/filesystems where atomic same-filesystem replacement semantics are documented and verified. Test explicit alternate-output fallback separately. Run headless tests on Windows, Linux, macOS, and Android Termux; report each platform/filesystem result rather than extrapolating support.

## Changes to the format

Changes affecting bytes on disk, cryptographic AAD, key derivation, nonce handling, record framing, or compatibility must be documented in the format specification and reviewed before implementation.

Until the format is frozen, all proposed layouts are experimental and may change.

## Pull requests

A good pull request should include:

- Motivation and scope.
- Design explanation.
- Tests and test results.
- Compatibility impact.
- Security implications.
- Known limitations.

Small, reviewable changes are preferred over large changes that combine unrelated features.
