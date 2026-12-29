# Contributing

NXC is an experimental executable CLI prototype with an unfrozen candidate format. Contributions should prioritize correctness, clarity, portability, and security.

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
10. Keep development and conformance tests headless and command-line driven. Plan for Windows and Linux, with Android Termux as a later device-validation target; macOS is out of scope. Document prerequisites and do not claim platform support without test evidence.
11. Use the Unicode version and path collision rules pinned by the format specification. Do not substitute host-locale case conversion or filesystem normalization for format-defined behavior.
12. Each separate archive-access operation MUST require explicit password entry. Do not persist or automatically reuse passwords, KEKs, or unwrapped master keys. Avoid command-line arguments and environment variables for interactive secrets; never log secret material.
13. Keep secret buffers short-lived, minimize copies, and clear mutable buffers on a best-effort basis. Never claim guaranteed erasure from RAM, swap, crash dumps, or runtime-managed copies.
14. Keep all tests headless and command-line driven. Run on Windows and Linux, and on Android Termux when device validation is available. macOS is out of scope. Report actual platform results rather than extrapolating support.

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
