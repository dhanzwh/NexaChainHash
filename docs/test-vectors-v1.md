# NXC v1 Deterministic Test Vectors

**Status:** Independently reproduced by the Go reference harness in Ubuntu and Windows CI; candidate format remains unfrozen  
**Document version:** 0.2.1  
**Purpose:** Verify primitive APIs, byte serialization, key derivation, key wrapping, and DATA-record authentication. These fixtures do not freeze the format.

All hexadecimal strings are byte sequences in display order. Integers in the container are little-endian. The deterministic values below are test-only and MUST NEVER be used to create real archives.

## 1. Test profile

The fixture uses Argon2id v1.3 with 64 MiB, 2 passes, 1 lane, and a 16-byte salt. This deliberately smaller profile makes test execution practical. It is not the proposed production profile (256 MiB, 3 passes, 4 lanes).

| Input | Value |
|---|---|
| Password UTF-8 | `correct horse battery staple` |
| Password bytes (hex) | `636f727265637420686f727365206261747465727920737461706c65` |
| Salt | `a0a1a2a3a4a5a6a7a8a9aaabacadaeaf` |
| Argon2 version | 19 (0x13) |
| Memory | 65536 KiB |
| Passes | 2 |
| Lanes | 1 |
| Output length | 32 bytes |
| Expected KEK | `26995e5466d39be7d873e16782c02b073c718664e4dab83edaa7ef6d93fbc61b` |

A conforming Argon2id implementation must produce the exact KEK above for these inputs.

## 2. HKDF-SHA-512 vector

This vector checks the HKDF-SHA-512 extract-and-expand operation independently of Argon2id.

| Input | Value |
|---|---|
| IKM | `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f` |
| Salt | `101112131415161718191a1b1c1d1e1f` |
| Info (ASCII) | `NXC-v1/data` |
| Output length | 32 bytes |
| Expected OKM | `75cd12befe7ca8a097296a9430943d663fa2760d443bf40644006feda1857dfd` |

The info string is case-sensitive and has no terminating NUL byte.

## 3. XChaCha20-Poly1305 primitive vector

| Input | Value |
|---|---|
| Key | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| Nonce | `202122232425262728292a2b2c2d2e2f3031323334353637` |
| AAD (UTF-8) | `NXC-v1 deterministic test AAD` |
| Plaintext (UTF-8) | `NXC test vector: authenticated payload.` |
| Ciphertext followed by 16-byte tag | `53010eeb0f5267ff18c835de3c2873eb1d34a448b7f668c188023d5d6a5dca7250384c2da08708078c257eeb47a18d2f0221f552fc9dd6` |

The AEAD API must return ciphertext concatenated with the 16-byte tag, or the implementation must split/recombine those bytes without changing their order. Decryption with a changed AAD, nonce, key, ciphertext, or tag must fail.

## 4. Complete fixed-header and wrapped-master-key fixture

This fixture serializes the 140-byte header and verifies password wrapping. It reuses the Argon2id inputs from section 1.

### 4.1 Inputs

- Master key: `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- Archive ID: `b0b1b2b3b4b5b6b7b8b9babbbcbdbebf`
- Wrap nonce: `c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7`
- Wrapping AAD: exact header prefix bytes 0 through 67, shown below.

### 4.2 Expected 140-byte header

```text
4e58430d0a1a0a00
01000000
8c000000
00000000
0100
0100
00000100
02000000
01000000
a0a1a2a3a4a5a6a7a8a9aaabacadaeaf
b0b1b2b3b4b5b6b7b8b9babbbcbdbebf
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7
24880471eab2a52ddabc8bff06721ca7d82778a6de6f1e9bcec3e50977b7f935
8a3964b11b350e179fddd51307674388
```

The first 68 bytes are the wrapping AAD. The next 24 bytes are the XChaCha nonce. The final 48 bytes are the 32-byte wrapped master-key ciphertext followed by its 16-byte tag. Total length MUST be exactly 140 bytes.

## 5. Authenticated DATA-record fixture

This fixture uses the master key from section 4. Derive the data key with HKDF-SHA-512:
- IKM: the 32-byte master key.
- Salt: the 16-byte archive ID from section 4.
- Info: ASCII `NXC-v1/data`.
- Output: 32 bytes.

Expected data key:

```text
a3438cb38a36a1fb3b37712e3f7958b0a1d0710574310e521dafc63b03c5651b
```

Record fields:

| Field | Value |
|---|---|
| Type | 1 (DATA) |
| Flags | 0 |
| Reserved | 0 |
| Sequence | 0 |
| Object ID | `0102030405060708090a0b0c0d0e0f10` |
| Chunk index | 0 |
| Compression ID | 0 (stored) |
| Uncompressed length | 18 |
| Payload length | 18 |
| Nonce | `d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef` |
| Plaintext | `NXC vector payload` |

Expected 76-byte record header:

```text
010000000000000000000000
0102030405060708090a0b0c0d0e0f10
00000000
0000
0000
1200000000000000
1200000000000000
d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef
```

The Alpha 0.08 AAD change was superseded in Alpha 0.09. The current candidate again uses the exact concatenation of fixed-header bytes 0–67 and the complete 76-byte record header, which is the construction used to generate this fixture. The existing expected ciphertext and tag therefore remain the candidate expected values. They still require independent reproduction before format freeze. Expected ciphertext followed by tag:

```text
c34bada5b76c7a4cbc9710ffc733aff7765a4910ce365fcd391b274d48cfb3e1d44d
```

The ciphertext is 18 bytes and the tag is 16 bytes. The complete record occupies 76 + 18 + 16 = 110 bytes.

## 6. Negative tests

An implementation test suite MUST include at least these cases:

1. Flip one bit in the header's authenticated prefix and verify master-key unwrap fails.
2. Use a wrong password and verify unwrap fails without exposing a partial master key.
3. Flip one bit in the wrapped-key ciphertext or tag and verify unwrap fails.
4. Flip one bit in the DATA record header, including sequence, object ID, chunk index, lengths, or nonce, and verify DATA authentication fails.
5. Flip one bit in DATA ciphertext or tag and verify authentication fails.
6. Supply a record shorter than 76 bytes or shorter than its declared ciphertext-plus-tag length and reject it before allocation.
7. Supply a declared payload length that overflows arithmetic or exceeds configured limits and reject it.
8. Change the HKDF info label's case and verify the derived key differs.
9. Change the Argon2id salt or any KDF parameter and verify the derived KEK differs.
10. Ensure unauthenticated DATA plaintext is never passed to a decompressor.

## 7. Reproducibility and review status

The expected Argon2id value was generated with argon2-cffi 25.1.0 (Argon2 version 0x13). HKDF-SHA-512 was generated with Python's standard-library HMAC/SHA-512 primitives. XChaCha20-Poly1305 values were generated with libsodium 1.0.18 using its XChaCha20-Poly1305-IETF API. The Go reference harness under `reference/go` independently reproduces these values in CI. This establishes byte-level conformance for the listed fixtures, not cryptographic security or a frozen format.

These historical vectors cover primitive and DATA-record paths only. The primitive and DATA-record fixtures have been independently reproduced by the Go harness. They do not yet define a complete archive fixture containing a canonical MANIFEST and FOOTER. A complete deterministic archive fixture is now included in Section 8. A full fixture must also test JCS canonicalization, offsets, sequence/count cross-checks, final-record enforcement, and trailing-byte rejection.

## 8. Security warning

All keys, passwords, salts, nonces, and IDs in this document are public deterministic test values. They are intentionally predictable and MUST NOT be used for real encryption, password storage, or production archives.


## 8. Complete deterministic archive fixture

A complete deterministic fixture is stored at `tests/fixtures/nxc-v1-complete.bin`. It contains the 140-byte header, one stored DATA record, one encrypted canonical MANIFEST, and one encrypted canonical FOOTER. Its total length is 801 bytes and its SHA-256 is:

```text
eefe3ed682159eacc6b44a6d63b6a1e4fc4bd7c1d20cbf538c06c41f9d00bf67
```

The fixture uses only public deterministic test material from this document. It MUST NOT be used as a real archive or as a source of production keys/nonces.

| Record | Sequence | Header offset | Payload length |
|---|---:|---:|---:|
| DATA | 0 | 140 | 18 |
| MANIFEST | 1 | 250 | 258 |
| FOOTER | 2 | 600 | 109 |

The footer declares one DATA record, MANIFEST sequence 1, MANIFEST offset 250, and three total records. The final FOOTER record ends at byte 801 with no trailing bytes.

Regenerate the fixture from the repository root:

```sh
python scripts/generate_test_fixture.py tests/fixtures/nxc-v1-complete.bin
```

The Python generator is a reproducibility tool for the repository implementation, not an independent cryptographic implementation. The separate Go reference harness under `reference/go` uses `golang.org/x/crypto` v0.31.0 for Argon2id and XChaCha20-Poly1305 and independently checks the primitive vectors, wrapped header, DATA record, and complete archive fixture. CI runs this harness with Go 1.23.0. The independent Go harness passed on Ubuntu and Windows in CI run 52315722968.

The Python test suite checks the expected primitive values, deterministic fixture hash, and full archive reader verification. These tests do not by themselves count as independent reproduction.
