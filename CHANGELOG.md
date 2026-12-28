# Changelog

All notable project changes are recorded here.

## [Alpha 0.02] - 2026-12-28

### Added
- Added a byte-level NXC v1 candidate specification covering the fixed header, key wrapping, record framing, key separation, manifest, footer, streaming, and parser limits.
- Defined initial algorithm identifiers, KDF parameter bounds, record types, sequence rules, and authenticated-data construction.
- Added explicit path-safety and decompression-limit requirements.

### Changed
- Marked the Alpha 0.01 structural draft as superseded and historical.
- Updated the README to reflect the Alpha 0.02 specification phase.
- Clarified that the repository is private and currently has no license grant.

### Not implemented
- No archive parser or writer.
- No cryptographic implementation.
- No compression implementation.
- No GPU backend.
- No frozen interoperable binary format or production security claim.

## [Alpha 0.01] - 2026-12-28

### Added
- Initialized the NXC repository documentation.
- Recorded the initial security architecture and threat model.
- Added a non-normative draft of the version 1 archive layout.
- Added development milestones and contribution guidance.

### Not implemented
- No archive parser or writer.
- No cryptographic implementation.
- No compression implementation.
- No GPU backend.
- No stable binary compatibility or production security claim.
