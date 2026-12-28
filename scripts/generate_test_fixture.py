#!/usr/bin/env python3
"""Generate the deterministic NXC conformance archive fixture. TEST DATA ONLY."""
from __future__ import annotations
import argparse
from pathlib import Path
from nxc.crypto import argon2id, aead_encrypt, hkdf_sha512
from nxc.format import canonical_json, pack_header, pack_record

PASSWORD = b"correct horse battery staple"
SALT = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
ARCHIVE_ID = bytes.fromhex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
MASTER_KEY = bytes(range(32))
WRAP_NONCE = bytes(range(0xc0, 0xd8))
DATA_NONCE = bytes(range(0xd8, 0xf0))
MANIFEST_NONCE = bytes(range(0xe0, 0xf8))
FOOTER_NONCE = bytes(range(0xf0, 0x100)) + bytes(range(0x00, 0x08))
OBJECT_ID = bytes(range(1, 17))
PLAINTEXT = b"NXC vector payload"


def build_fixture() -> bytes:
    memory_kib, passes, lanes = 65536, 2, 1
    prefix = pack_header(memory_kib, passes, lanes, SALT, ARCHIVE_ID, WRAP_NONCE, bytes(48))[:68]
    kek = argon2id(PASSWORD, SALT, memory_kib, passes, lanes)
    wrapped = aead_encrypt(bytes(kek), WRAP_NONCE, MASTER_KEY, prefix)
    header = pack_header(memory_kib, passes, lanes, SALT, ARCHIVE_ID, WRAP_NONCE, wrapped)
    data_key = hkdf_sha512(MASTER_KEY, ARCHIVE_ID, b"NXC-v1/data")
    manifest_key = hkdf_sha512(MASTER_KEY, ARCHIVE_ID, b"NXC-v1/manifest")
    footer_key = hkdf_sha512(MASTER_KEY, ARCHIVE_ID, b"NXC-v1/footer")

    data_header = pack_record(1, 0, OBJECT_ID, 0, 0, len(PLAINTEXT), len(PLAINTEXT), DATA_NONCE)
    data_record = data_header + aead_encrypt(data_key, DATA_NONCE, PLAINTEXT, header[:68] + data_header)
    manifest_offset = len(header) + len(data_record)
    manifest = {
        "schema": 1, "archive_id": ARCHIVE_ID.hex(),
        "files": [{
            "id": OBJECT_ID.hex(), "path": "vector.txt", "kind": "file",
            "size": str(len(PLAINTEXT)), "mtime_ns": None, "mode": 420,
            "chunks": [{"sequence": "0", "index": 0, "offset": str(len(header)),
                        "plain_length": str(len(PLAINTEXT))}],
        }],
    }
    manifest_raw = canonical_json(manifest)
    manifest_header = pack_record(2, 1, bytes(16), 0, 0, 0, len(manifest_raw), MANIFEST_NONCE)
    manifest_record = manifest_header + aead_encrypt(
        manifest_key, MANIFEST_NONCE, manifest_raw, header[:68] + manifest_header)

    footer = {"schema": 1, "data_record_count": "1", "manifest_sequence": "1",
              "manifest_offset": str(manifest_offset), "total_record_count": "3"}
    footer_raw = canonical_json(footer)
    footer_header = pack_record(3, 2, bytes(16), 0, 0, 0, len(footer_raw), FOOTER_NONCE)
    footer_record = footer_header + aead_encrypt(
        footer_key, FOOTER_NONCE, footer_raw, header[:68] + footer_header)
    return header + data_record + manifest_record + footer_record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(build_fixture())
    print(f"wrote {args.output} ({args.output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
