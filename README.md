# NXC

**NexaChainHash** is the working name of a cross-platform archive and compression format using the .nxc extension.

> **Version:** Alpha 0.09  
> **Status:** Normative format candidate under review  
> **Security status:** Experimental design. Not suitable for protecting real secrets.

NXC aims to provide a portable archive format with authenticated encryption, protected archive metadata, configurable compression, and optional hardware acceleration. CPU-only operation is mandatory; GPU acceleration is optional.

## Project goals

- Cross-platform archive creation, inspection, and extraction.
- Password-based protection using a reviewed password KDF.
- Authenticated encryption of file data and sensitive archive metadata.
- Chunk-based processing for bounded memory use and random access.
- Compression separated from encryption.
- CPU fallback on every supported platform.
- Versioned format design with explicit compatibility rules.
- Security-first engineering, testing, and independent review.

## Current design

| Area | Current proposal |
|---|---|
| Password model | One password per archive |
| Password KDF | Argon2id |
| Initial KDF profile candidate | 256 MiB, 3 passes, 4 lanes |
| Master key | Random 256-bit key |
| Key derivation | HKDF-SHA-512 |
| Authenticated encryption | XChaCha20-Poly1305 |
| Nonce | 192-bit CSPRNG-generated nonce per encrypted record |
| Compression | Zstandard candidate default; LZMA2 deferred |
| GPU | Optional compression acceleration only |
| CPU fallback | Required |

These are design choices and candidates, not proof of security. The binary format remains under review and may change.

## Project status

Alpha 0.01 established the repository and initial threat model. Alpha 0.03 is performing specification verification. Alpha 0.07 pinned Unicode 15.1.0 normalization and case folding, and defined conservative cross-platform path, filename, collision, and length rules. Alpha 0.09 defines per-operation password entry: each separate archive operation requires the user to enter the password again, and NXC must not persist or automatically reuse it. Password rotation is not a required v1 feature. Record authentication binds the complete fixed-header prefix and record header. These rules remain subject to independent review and conformance testing.

There is **no production-ready archive writer, reader, encryption implementation, or compatibility guarantee**. Password rotation is outside the current v1 feature scope. Passwords and derived keys are not stored persistently by the format or application. Do not use this project to store sensitive data.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [NXC v1 format specification](docs/format-v1-spec.md)
- [Test-vector plan and requirements](docs/test-vectors.md)
- [Initial deterministic test vectors](docs/test-vectors-v1.md)
- [Historical structural draft](docs/format-v1-draft.md)
- [Roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Command-line and platform testing

NXC development and conformance tests MUST be runnable without a graphical interface. The planned test workflow targets Windows (PowerShell or Command Prompt), Linux, macOS, and Android through Termux. Scripts SHOULD use portable command-line tools and document platform-specific prerequisites. A test MUST NOT be described as cross-platform until it has actually been run on the claimed platforms; unavailable platforms must be reported explicitly.

## Development principles

1. Use established, reviewed cryptographic primitives. Never invent a cipher or password hash.
2. Treat the complete construction and implementation as security-sensitive, not just the selected algorithms.
3. Authenticate encrypted records before exposing plaintext to decompression or file output.
4. Fail closed on malformed, unsupported, or unauthenticated input.
5. Enforce explicit resource limits before expensive allocation or computation.
6. Keep format documentation, test vectors, and implementation behavior in sync.
7. Do not claim security properties that have not been demonstrated and independently reviewed.

## Naming

NXC and .nxc are working identifiers for this repository. A final public product name and trademark or namespace checks are outside this alpha milestone.

## Repository access and licensing

This repository is currently private and intended for the project owners and collaborators only. **No license has been granted.** No LICENSE file is present, and no permission to redistribute, publish, sublicense, or reuse the source or documentation should be inferred.

A license and public-source policy will be considered later, when the implementation is mature and the maintainers decide whether and how to publish it. Repository privacy is an access-control setting, not a substitute for a license.
