import os
from pathlib import Path
import pytest
from nxc.archive import create_archive, inspect_archive, extract_archive, ArchiveError
from nxc.format import validate_path, validate_path_set, FormatError

PASSWORD='correct horse battery staple'

@pytest.fixture
def sample(tmp_path):
    src=tmp_path/'source'; src.mkdir(); (src/'sub').mkdir()
    (src/'hello.txt').write_text('NXC round-trip test\n'*1000,encoding='utf-8')
    (src/'sub'/'empty.bin').write_bytes(b'')
    (src/'sub'/'large.bin').write_bytes(os.urandom(4*1024*1024+321))
    return src

def test_round_trip_and_verify(tmp_path,sample):
    archive=tmp_path/'sample.nxc'
    create_archive(archive,[sample],PASSWORD,kdf_profile=(65536,2,1))
    m=inspect_archive(archive,PASSWORD,verify_data=True)
    assert len(m['files'])==5
    dest=tmp_path/'out'
    extract_archive(archive,dest,PASSWORD)
    for rel in ['source/hello.txt','source/sub/empty.bin','source/sub/large.bin']:
        assert (dest/rel).read_bytes()==(sample/Path(rel).relative_to('source')).read_bytes()

def test_wrong_password_rejected(tmp_path,sample):
    archive=tmp_path/'badpass.nxc'
    create_archive(archive,[sample],PASSWORD,kdf_profile=(65536,2,1))
    with pytest.raises(ArchiveError): inspect_archive(archive,'wrong password')

def test_truncation_rejected(tmp_path,sample):
    archive=tmp_path/'truncated.nxc'
    create_archive(archive,[sample],PASSWORD,kdf_profile=(65536,2,1))
    archive.write_bytes(archive.read_bytes()[:-9])
    with pytest.raises((ArchiveError,FormatError)): inspect_archive(archive,PASSWORD)

def test_tampered_data_rejected(tmp_path,sample):
    archive=tmp_path/'tampered.nxc'
    create_archive(archive,[sample],PASSWORD,kdf_profile=(65536,2,1))
    raw=bytearray(archive.read_bytes()); raw[140+76+4]^=1; archive.write_bytes(raw)
    with pytest.raises(ArchiveError): inspect_archive(archive,PASSWORD,verify_data=True)

def test_unsafe_paths_rejected():
    for path in ('../escape','/absolute','a\\b','C:/drive','CON.txt','a/../b','bad:name'):
        with pytest.raises(FormatError): validate_path(path)

def test_casefold_collisions_rejected():
    with pytest.raises(FormatError): validate_path_set([('Folder/a','file'),('folder/b','file')])

def test_existing_extraction_target_not_overwritten(tmp_path,sample):
    archive=tmp_path/'no-overwrite.nxc'
    create_archive(archive,[sample],PASSWORD,kdf_profile=(65536,2,1))
    dest=tmp_path/'out'; (dest/'source').mkdir(parents=True); (dest/'source'/'hello.txt').write_text('keep')
    with pytest.raises(ArchiveError): extract_archive(archive,dest,PASSWORD)
    assert (dest/'source'/'hello.txt').read_text()=='keep'

def test_manifest_duplicate_json_keys_rejected():
    from nxc.format import parse_canonical_json
    with pytest.raises(FormatError):
        parse_canonical_json(b'{"schema":1,"schema":1}')

def test_superscript_windows_reserved_name_rejected():
    with pytest.raises(FormatError):
        validate_path('COM\u00b9.txt')

def test_tampered_file_is_not_published(tmp_path,sample):
    archive=tmp_path/'extract-tampered.nxc'
    create_archive(archive,[sample],PASSWORD,kdf_profile=(65536,2,1))
    raw=bytearray(archive.read_bytes()); raw[140+76+2]^=0x40; archive.write_bytes(raw)
    dest=tmp_path/'safe-out'
    with pytest.raises(ArchiveError): extract_archive(archive,dest,PASSWORD)
    assert not (dest/'source'/'hello.txt').exists()


@pytest.mark.parametrize("profile", [
    (65535, 2, 1),
    (524289, 2, 1),
    (65536, 1, 1),
    (65536, 11, 1),
    (65536, 2, 17),
    (65536.0, 2, 1),
    (65536, True, 1),
])
def test_writer_rejects_unsafe_kdf_profiles(tmp_path, sample, profile):
    with pytest.raises((ArchiveError, FormatError)):
        create_archive(tmp_path / "invalid-kdf.nxc", [sample], PASSWORD, kdf_profile=profile)
    assert not (tmp_path / "invalid-kdf.nxc").exists()


@pytest.mark.parametrize("bad_index", [0.0, True, "0", -1, 2**32])
def test_manifest_rejects_non_integer_or_out_of_range_chunk_index(bad_index):
    from nxc.archive import _validate_manifest
    from types import SimpleNamespace

    aid = bytes.fromhex("11" * 16)
    obj = bytes.fromhex("22" * 16)
    manifest = {
        "schema": 1,
        "archive_id": aid.hex(),
        "files": [{
            "id": obj.hex(), "path": "file.bin", "kind": "file", "size": "1",
            "mtime_ns": None, "mode": 0,
            "chunks": [{
                "sequence": "0", "index": bad_index, "offset": "140", "plain_length": "1"
            }]
        }]
    }
    record = SimpleNamespace(sequence=0, offset=140, object_id=obj, chunk_index=0, plain_length=1)
    with pytest.raises(ArchiveError):
        _validate_manifest(manifest, aid, [record])


@pytest.mark.parametrize("bad_size", ["9" * 5000, "18446744073709551616", "00", "+1"])
def test_manifest_rejects_oversized_or_noncanonical_file_size(bad_size):
    from nxc.archive import _validate_manifest

    aid = bytes.fromhex("11" * 16)
    manifest = {
        "schema": 1, "archive_id": aid.hex(),
        "files": [{
            "id": "22" * 16, "path": "empty.bin", "kind": "file",
            "size": bad_size, "mtime_ns": None, "mode": 0, "chunks": []
        }]
    }
    with pytest.raises(ArchiveError):
        _validate_manifest(manifest, aid, [])


def test_header_writer_and_reader_share_kdf_bounds():
    from nxc.format import pack_header, unpack_header

    with pytest.raises(FormatError):
        pack_header(524289, 3, 4, bytes(16), bytes(16), bytes(24), bytes(48))
    raw = bytearray(pack_header(65536, 2, 1, bytes(16), bytes.fromhex("01" * 16),
                                bytes(24), bytes(48)))
    # Argon2 memory cost begins at byte offset 24 in the fixed header.
    raw[24:28] = (524289).to_bytes(4, "little")
    with pytest.raises(FormatError):
        unpack_header(bytes(raw))


@pytest.mark.parametrize("cut", [0, 139, 140, 215, 225])
def test_truncation_at_header_and_record_boundaries_rejected(tmp_path, sample, cut):
    archive = tmp_path / "boundary-truncated.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    raw = archive.read_bytes()
    archive.write_bytes(raw[:cut])
    with pytest.raises((ArchiveError, FormatError)):
        inspect_archive(archive, PASSWORD)


@pytest.mark.parametrize("raw", [
    b'[' * 65 + b'0' + b']' * 65,
    b'{"a":' + b'[' * 65 + b'0' + b']' * 65 + b'}',
])
def test_canonical_json_rejects_excessive_nesting(raw):
    from nxc.format import parse_canonical_json

    with pytest.raises(FormatError):
        parse_canonical_json(raw)


def test_canonical_json_rejects_unpaired_surrogate():
    from nxc.format import parse_canonical_json

    with pytest.raises(FormatError):
        parse_canonical_json(b'"\\ud800"')


def test_canonical_json_requires_bytes():
    from nxc.format import parse_canonical_json

    with pytest.raises(FormatError):
        parse_canonical_json('{"schema":1}')
