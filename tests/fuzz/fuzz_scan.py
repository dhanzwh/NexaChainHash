"""Atheris target for the complete NXC record scanner.

The KDF and AEAD calls are deterministic stubs so each iteration reaches
record sequencing, bounded seeking, metadata placement, canonical manifest
validation, and footer consistency checks without running Argon2id or relying
on ciphertext validity. Real cryptographic behavior remains covered by the
known-answer and complete-archive fixture tests.
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from nxc import archive as archive_module
    from nxc.archive import ArchiveError
    from nxc.format import FormatError, canonical_json


DATA_KEY = b"D" * 32
MANIFEST_KEY = b"M" * 32
FOOTER_KEY = b"F" * 32
MANIFEST = canonical_json({
    "schema": 1,
    "archive_id": "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "files": [{
        "id": "0102030405060708090a0b0c0d0e0f10",
        "path": "vector.txt",
        "kind": "file",
        "size": "18",
        "mtime_ns": None,
        "mode": 0o644,
        "chunks": [{
            "sequence": "0",
            "index": 0,
            "offset": "140",
            "plain_length": "18",
        }],
    }],
})
FOOTER = canonical_json({
    "schema": 1,
    "data_record_count": "1",
    "manifest_sequence": "1",
    "manifest_offset": "250",
    "total_record_count": "3",
})
MAX_FUZZ_INPUT = 2 * 1024 * 1024

# This target intentionally bypasses expensive cryptography, not format checks.
archive_module.argon2id = lambda *_args: bytearray(32)
archive_module._keys = lambda *_args: (DATA_KEY, MANIFEST_KEY, FOOTER_KEY)


def _fake_aead_decrypt(key, _nonce, _ciphertext, _aad):
    if key == bytes(32):
        return bytes(32)
    if key == MANIFEST_KEY:
        return MANIFEST
    if key == FOOTER_KEY:
        return FOOTER
    raise ArchiveError("unexpected fuzz harness key")


archive_module.aead_decrypt = _fake_aead_decrypt

_temp_dir = tempfile.TemporaryDirectory(prefix="nxc-scan-fuzz-")
_archive_path = Path(_temp_dir.name) / "input.nxc"


def TestOneInput(data: bytes) -> None:
    if len(data) > MAX_FUZZ_INPUT:
        return
    _archive_path.write_bytes(data)
    try:
        opened, _header, _manifest, _records, _data_key = archive_module._scan(
            _archive_path, "NXC scanner fuzz password"
        )
    except (ArchiveError, FormatError):
        return
    else:
        opened.close()


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
