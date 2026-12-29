from __future__ import annotations
import hashlib
import subprocess
import sys
import pytest
from pathlib import Path

from nxc.archive import inspect_archive
from nxc.crypto import argon2id, aead_decrypt, aead_encrypt, hkdf_sha512
from nxc.format import FormatError, RECORD, pack_header, pack_record, unpack_header, unpack_record

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "nxc-v1-complete.bin"
PASSWORD = b"correct horse battery staple"


def hx(value: str) -> bytes:
    return bytes.fromhex(value)


def test_argon2id_known_answer():
    got = argon2id(PASSWORD, hx("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"), 65536, 2, 1)
    assert got.hex() == "26995e5466d39be7d873e16782c02b073c718664e4dab83edaa7ef6d93fbc61b"


def test_hkdf_sha512_known_answer():
    got = hkdf_sha512(bytes(range(0x40, 0x60)), bytes(range(0x10, 0x20)), b"NXC-v1/data")
    assert got.hex() == "75cd12befe7ca8a097296a9430943d663fa2760d443bf40644006feda1857dfd"


def test_xchacha20_poly1305_known_answer():
    key = bytes(range(32))
    nonce = bytes(range(0x20, 0x38))
    aad = b"NXC-v1 deterministic test AAD"
    plain = b"NXC test vector: authenticated payload."
    expected = hx("53010eeb0f5267ff18c835de3c2873eb1d34a448b7f668c188023d5d6a5dca7250384c2da08708078c257eeb47a18d2f0221f552fc9dd6")
    assert aead_encrypt(key, nonce, plain, aad) == expected
    assert aead_decrypt(key, nonce, expected, aad) == plain


def test_complete_archive_fixture_is_deterministic_and_valid(tmp_path):
    generated = tmp_path / "fixture.bin"
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_test_fixture.py"), str(generated)],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    fixture = FIXTURE.read_bytes()
    assert generated.read_bytes() == fixture
    assert hashlib.sha256(fixture).hexdigest() == "eefe3ed682159eacc6b44a6d63b6a1e4fc4bd7c1d20cbf538c06c41f9d00bf67"
    manifest = inspect_archive(FIXTURE, "correct horse battery staple", verify_data=True)
    assert manifest["archive_id"] == "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    assert manifest["files"][0]["path"] == "vector.txt"
    assert manifest["files"][0]["chunks"][0]["offset"] == "140"
    assert len(fixture) == 801


def test_pack_header_requires_bytes_like_fields_and_exact_lengths():
    valid = (bytes(16), bytes(range(16)), bytes(range(24)), bytes(range(48)))
    for index, invalid in (
        (0, "s" * 16),
        (1, bytes(15)),
        (2, bytes(23)),
        (3, bytes(47)),
    ):
        fields = list(valid)
        fields[index] = invalid
        with pytest.raises(FormatError):
            pack_header(65536, 2, 1, *fields)


def test_pack_header_accepts_bytes_like_values():
    raw = pack_header(
        65536, 2, 1, bytearray(16), memoryview(bytes(range(16))),
        bytearray(range(24)), memoryview(bytes(range(48))),
    )
    assert len(raw) == 140
    assert unpack_header(raw)["memory"] == 65536


@pytest.mark.parametrize(
    "fields",
    [
        (True, 0, bytes(range(1, 17)), 0, 0, 1, 1, bytes(24)),
        (1, -1, bytes(range(1, 17)), 0, 0, 1, 1, bytes(24)),
        (1, 0, bytes(15), 0, 0, 1, 1, bytes(24)),
        (1, 0, bytes(range(1, 17)), -1, 0, 1, 1, bytes(24)),
        (1, 0, bytes(range(1, 17)), 0, 2, 1, 1, bytes(24)),
        (1, 0, bytes(range(1, 17)), 0, 1, 10, 10, bytes(24)),
        (2, 0, bytes(16), 0, 0, 0, 0, bytes(24)),
        (3, 0, bytes(16), 1, 0, 0, 1, bytes(24)),
    ],
)
def test_pack_record_rejects_invalid_writer_fields(fields):
    with pytest.raises(FormatError):
        pack_record(*fields)


def test_pack_record_accepts_valid_metadata_record():
    raw = pack_record(2, 7, bytes(16), 0, 0, 0, 12, bytes(range(24)))
    parsed = unpack_record(raw, 140, 216)
    assert parsed.kind == 2
    assert parsed.sequence == 7
    assert parsed.payload_length == 12



def test_compressed_record_payload_must_be_smaller_than_plaintext():
    nonce = bytes(range(24))
    object_id = bytes(range(1, 17))

    smaller = pack_record(1, 0, object_id, 0, 1, 10, 9, nonce)
    assert unpack_record(smaller, 0, 76).payload_length == 9

    for payload_length in (10, 11):
        with pytest.raises(FormatError, match="smaller than plaintext"):
            pack_record(1, 0, object_id, 0, 1, 10, payload_length, nonce)

        invalid = RECORD.pack(
            1, 0, 0, 0, object_id, 0, 1, 0, 10, payload_length, nonce
        )
        with pytest.raises(FormatError, match="smaller than plaintext"):
            unpack_record(invalid, 0, 76)
