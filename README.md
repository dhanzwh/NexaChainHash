# NXC

**NXC** is the working name of a cross-platform archive and compression format using the `.nxc` extension.

> **Version:** Alpha 0.01  
> **Status:** Architecture and specification phase  
> **Security status:** Experimental design. Not suitable for protecting real secrets.

NXC aims to provide a portable archive format with authenticated encryption, protected archive metadata, configurable compression, and optional hardware acceleration. CPU-only operation is a mandatory baseline; GPU acceleration is an optional performance feature.

## Project goals

- Cross-platform archive creation, inspection, and extraction.
- Strong password-based protection using a reviewed password KDF.
- Authenticated encryption of file data and sensitive archive metadata.
- Chunk-based processing for bounded memory use and random access.
- Compression separated from encryption.
- CPU fallback on every supported platform.
- Versioned format design with explicit compatibility rules.
- Security-first engineering, testing, and independent review.

## Alpha 0.01 design decisions

| Area | Current proposal |
|---|---|
| Password model | One password per archive |
| Password KDF | Argon2id |
| Initial KDF benchmark candidate | 256 MiB, 3 passes, 4 lanes |
| Master key | Random 256-bit key |
| Key derivation | HKDF-SHA-512 |
| Authenticated encryption | XChaCha20-Poly1305 |
| Chunk nonce | 192-bit CSPRNG-generated nonce |
| Compression default | Zstandard |
| High-compression option | LZMA2 |
| GPU | Optional compression acceleration only |
| CPU fallback | Required |

These values are design candidates, not a frozen wire-format standard. KDF parameters, record limits, nonce policy, and the binary layout must be reviewed and tested before implementation is considered secure.

## Current state

Alpha 0.01 establishes the repository, design constraints, threat model, and development roadmap. It does **not** yet provide an archive writer, reader, encryption implementation, or compatibility guarantee.

Do not use this project to store sensitive data. Do not describe NXC archives as unbreakable or production-secure.

## Documentation

- [Architecture](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Format specification draft](docs/format-v1-draft.md)
- [Roadmap](docs/roadmap.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Development principles

1. Use established, reviewed cryptographic primitives. Never invent a cipher or password hash.
2. Treat the complete construction and implementation as security-sensitive, not just the selected algorithms.
3. Authenticate encrypted records before exposing plaintext to decompression or file output.
4. Fail closed on malformed, unsupported, or unauthenticated input.
5. Make resource limits explicit and enforce them before expensive allocation or computation.
6. Keep format documentation, test vectors, and implementation behavior in sync.
7. Do not claim security properties that have not been demonstrated and independently reviewed.

## Naming

NXC and `.nxc` are working identifiers for this repository. A final public product name and any trademark or namespace checks are outside the scope of this alpha milestone.

## License

No license has been selected yet. Until a license is added, do not assume that the repository grants permission to redistribute or reuse its contents.
