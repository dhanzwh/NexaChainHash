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
