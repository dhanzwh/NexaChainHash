# Alpha 0.03: NXC v1 Specification Consistency Audit

**Status:** Initial structural audit  
**Scope:** Byte layout and cross-document consistency only  
**Date:** 2026-12-28  
**Important:** This is an engineering review note, not an independent cryptographic audit and not a format-freeze approval.

## 1. Objective

Alpha 0.03 begins with one task: check whether the existing NXC v1 candidate specification and its current deterministic fixtures agree on byte layout and basic record framing.

No implementation code, new cryptographic primitive, compression feature, or format extension is introduced in this milestone.

## 2. Structural checks performed

### 2.1 Fixed header

The field widths in `docs/format-v1-spec.md` sum to 140 bytes:

| Region | Offset range | Size |
|---|---:|---:|
| Magic | 0–7 | 8 |
| Version | 8–11 | 4 |
| Header length | 12–15 | 4 |
| Flags | 16–19 | 4 |
| Suite ID | 20–21 | 2 |
| KDF ID | 22–23 | 2 |
| Argon2 parameters | 24–35 | 12 |
| Password salt | 36–51 | 16 |
| Archive ID | 52–67 | 16 |
| Wrap nonce | 68–91 | 24 |
| Wrapped master-key ciphertext | 92–123 | 32 |
| Wrapped master-key tag | 124–139 | 16 |
| **Total** | **0–139** | **140** |

The serialized header fixture in `docs/test-vectors-v1.md` decodes to exactly 140 bytes. Its header-length field is 140 in little-endian form. The documented wrapping AAD prefix is exactly bytes 0 through 67, or 68 bytes.

**Result: PASS for field-width arithmetic and fixture length.**

### 2.2 Record header

The record-header fields sum to 76 bytes:

| Region | Offset range | Size |
|---|---:|---:|
| Type and flags | 0–1 | 2 |
| Reserved | 2–3 | 2 |
| Sequence | 4–11 | 8 |
| Object ID | 12–27 | 16 |
| Chunk index | 28–31 | 4 |
| Compression ID | 32–33 | 2 |
| Reserved | 34–35 | 2 |
| Uncompressed length | 36–43 | 8 |
| Payload length | 44–51 | 8 |
| Nonce | 52–75 | 24 |
| **Total** | **0–75** | **76** |

The DATA record fixture decodes to exactly 76 bytes. Its declared ciphertext length is 18 bytes and its tag is 16 bytes, so its complete serialized record length is 110 bytes.

**Result: PASS for field-width arithmetic and fixture length.**

### 2.3 Basic sequence and container ordering

The candidate ordering is internally consistent for the simple case:

- DATA records begin at sequence zero and increase by one.
- MANIFEST follows all DATA records.
- FOOTER follows MANIFEST and is the final record.
- For N DATA records, the proposed MANIFEST sequence is N, FOOTER sequence is N+1, and total record count is N+2.

This arithmetic should become an explicit conformance test when the complete archive fixture is added.

**Result: PASS for the basic sequence model. Full parser behavior remains untested.**

## 3. Findings requiring specification work

These are open questions or underspecified rules, not confirmed byte-layout failures.

### A03-01: DATA payload upper bound is not exact

The DATA section says payload length is nonzero and bounded, but does not define a precise maximum compressed payload length. The 16 MiB limit applies to uncompressed chunk length, not explicitly to compressed bytes.

**Required resolution:** Define a hard maximum compressed payload length and ensure it is compatible with the selected Zstandard frame profile and parser allocation limits.

### A03-02: Zstandard framing profile is incomplete

The current specification identifies standard Zstandard frames but does not yet define permitted frame options, maximum window size, dictionary policy, concatenated-frame behavior, skippable-frame handling, or exact trailing-input rules.

**Required resolution:** Specify a narrow, testable Zstandard profile before implementation.

### A03-03: Canonical JSON numeric and schema rules remain incomplete (candidate rules added in Alpha 0.06)

The specification uses JCS and decimal strings for 64-bit quantities, but still leaves some constraints open, including exact integer ranges for JSON numeric fields and strict schema validation behavior.

**Alpha 0.06 update:** The candidate specification now defines exact top-level, file-entry, chunk-entry, and footer keys; accepted JSON types; canonical signed and unsigned decimal-string grammars; integer ranges; nullability; array ordering; uniqueness; chunk-to-record cross-checks; and footer count/sequence relationships.

**Remaining verification:** Independently review these rules and add positive/negative fixtures for boundary values, wrong types, duplicate keys, non-canonical JCS input, and inconsistent cross-references. This finding is addressed at the candidate-specification level, not closed for format freeze.

### A03-04: Unicode and path collision policy is not fully portable (candidate rules added in Alpha 0.07)

**Alpha 0.07 update:** The candidate specification pins NFC normalization and Unicode Default Full Case Folding to Unicode 15.1.0. It defines conservative component restrictions, Windows reserved-name rejection, UTF-8 component and relative-path limits, deterministic collision keys, parent-directory spelling checks, and file/directory hierarchy conflict rejection.

**Remaining verification:** Add positive and negative path fixtures, then run the same CLI conformance suite on Windows, Linux, macOS, and Android Termux. This finding is specified at candidate level, not closed for format freeze.

### A03-05: Crash-safe header replacement for password changes is not specified

The architecture describes rewrapping the master key, while the format specification correctly leaves in-place mutation undefined. A safe replacement procedure still needs a platform-aware design.

**Required resolution:** Define an atomic replacement strategy that does not risk destroying the only valid wrapped master key during interruption.

### A03-06: Test vectors are not yet independently reproduced

The current fixtures identify their generating libraries, but no second independent implementation has yet reproduced all expected outputs. The complete MANIFEST and FOOTER path is also absent.

**Required resolution:** Keep the fixtures labelled as review fixtures until independent reproduction and complete-container vectors exist.

## 4. Security-model observations

- The record AAD construction binds the first 68 bytes of the fixed header and the complete 76-byte record header. This includes the stored record nonce and the interpretation-critical record fields.
- The wrapped master-key AAD is the first 68 bytes of the fixed header. The wrap nonce is separately supplied as the AEAD nonce.
- DATA, MANIFEST, and FOOTER use distinct HKDF-derived keys in the candidate design.
- The current 2^32 per-key record ceiling is a stated policy limit, not a substitute for correct CSPRNG operation or key separation.
- The format still requires independent cryptographic review. This structural audit does not establish cryptographic security.

## 5. Audit outcome

**Structural arithmetic: PASS.** The fixed-header and record-header field widths match their stated totals, and the existing header and DATA-record fixtures match those lengths.

**Specification completeness: NOT YET PASS.** The open findings above must be resolved before the format can be considered fully implementable.

**Cryptographic verification: NOT PERFORMED.** This audit did not independently regenerate Argon2id, HKDF, or XChaCha20-Poly1305 expected values.

## 6. Alpha 0.03 scope boundary

This document is the deliverable for the initial Alpha 0.03 task: a documented structural consistency audit.

The next task should be selected only after reviewing this audit. No archive engine implementation is authorized by this document, and NXC v1 remains an unfrozen candidate.


## 7. Alpha 0.06 audit update

The specification now has a strict candidate JSON schema and numeric-validation section. This update was a documentation change only. No parser was implemented, no JSON conformance tests were executed, and no independent review has yet confirmed interoperability. The A03-03 finding is therefore **specified but not independently verified**.


## 8. Alpha 0.07 audit update

The candidate path policy now pins Unicode 15.1.0 normalization and default full case folding, rejects a conservative set of cross-platform hazardous names, and defines deterministic collision and hierarchy checks. The README and contribution guidance establish a headless CLI testing target for Windows, Linux, macOS, and Android Termux. No executable path-validation code or cross-platform tests exist yet. A03-04 is therefore **specified but not independently verified**.


## 9. Alpha 0.08 audit update

The earlier record-AAD definition bound fixed-header bytes 0–67, including password salt and Argon2id parameters. Replacing those fields would invalidate every DATA, MANIFEST, and FOOTER tag, contradicting master-key rewrapping without content re-encryption.

Alpha 0.08 corrects candidate record AAD to bind fixed-header bytes 0–23, archive ID bytes 52–67, and the complete 76-byte record header. Password-envelope fields are excluded from record AAD; wrapped-master-key AAD remains bytes 0–67 and is recomputed during rotation.

The candidate rotation procedure requires full source authentication, a stable locked source, a same-directory exclusive temporary file, byte-for-byte copying of the encrypted record stream, validation under the new password, file synchronization, and atomic replacement. It defines fail-safe behavior where atomic replacement is unavailable and forbids automatic promotion of abandoned temporary files.

**A03-05 status: specified at candidate level, not implemented or platform-verified.** The revised record-AAD rule changes the earlier DATA-record fixture's AAD. That fixture is marked stale pending regeneration and independent reproduction. No crash-injection or filesystem durability tests have been run.


## 10. Alpha 0.09 password-model correction

The project owner clarified that the intended model is **per-operation password entry**, not password rotation. Every separate operation that accesses an encrypted archive (including inspection/listing and extraction) requires explicit password entry again. The same password can be reused by the user, but NXC must not remember or automatically reuse it.

Password rotation is not required for NXC v1 and is removed from the normative candidate. The Alpha 0.08 record-AAD exclusion of password-envelope fields was introduced only to support rotation; Alpha 0.09 supersedes that change. Record AAD is restored to the exact 68-byte fixed-header prefix plus the complete 76-byte record header. This also restores the original DATA-record fixture's AAD construction; the fixture is no longer stale for this reason, although it still needs independent reproduction.

The password is never stored in the archive. The application must not persist passwords, KEKs, or unwrapped master keys in settings, logs, telemetry, crash reports, credential stores, or unattended caches. Secret buffers should be short-lived and cleared on a best-effort basis, without claiming guaranteed erasure from system memory or runtime copies.

**A03-05 disposition: password-rotation requirement deferred outside NXC v1.** The candidate format no longer defines a password-rotation transaction. This is a scope decision, not a completed implementation.
