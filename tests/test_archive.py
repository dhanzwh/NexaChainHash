import os
import subprocess
import stat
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


@pytest.mark.parametrize("record_offset,sequence", [
    (140, 1),  # First DATA record must be sequence zero.
    (250, 3),  # MANIFEST must immediately follow the DATA sequence.
])
def test_scan_rejects_non_contiguous_record_sequences(tmp_path, record_offset, sequence):
    from nxc.archive import inspect_archive

    fixture = Path(__file__).parent / "fixtures" / "nxc-v1-complete.bin"
    raw = bytearray(fixture.read_bytes())
    raw[record_offset + 4:record_offset + 12] = sequence.to_bytes(8, "little")
    damaged = tmp_path / "sequence-gap.nxc"
    damaged.write_bytes(raw)

    with pytest.raises(ArchiveError, match="non-contiguous record sequence"):
        inspect_archive(damaged, PASSWORD)


def test_scan_rejects_duplicate_manifest_record_type(tmp_path):
    from nxc.archive import inspect_archive

    fixture = Path(__file__).parent / "fixtures" / "nxc-v1-complete.bin"
    raw = bytearray(fixture.read_bytes())
    # The final FOOTER is changed to a second MANIFEST. Its framing remains valid.
    raw[600] = 2
    damaged = tmp_path / "duplicate-manifest.nxc"
    damaged.write_bytes(raw)

    with pytest.raises(ArchiveError, match="duplicate or misplaced MANIFEST"):
        inspect_archive(damaged, PASSWORD)


@pytest.mark.parametrize(("field", "bad_value"), [
    ("data_record_count", "2"),
    ("manifest_sequence", "2"),
    ("manifest_offset", "251"),
    ("total_record_count", "4"),
    ("schema", 2),
])
def test_scan_rejects_authenticated_but_inconsistent_footer(tmp_path, field, bad_value):
    import json
    from nxc.archive import inspect_archive
    from nxc.crypto import argon2id, aead_decrypt, aead_encrypt, hkdf_sha512
    from nxc.format import canonical_json, unpack_header, unpack_record

    fixture = Path(__file__).parent / "fixtures" / "nxc-v1-complete.bin"
    raw = bytearray(fixture.read_bytes())
    header = unpack_header(bytes(raw[:140]))
    kek = argon2id(PASSWORD.encode("utf-8"), header["salt"],
                   header["memory"], header["passes"], header["lanes"])
    master = aead_decrypt(bytes(kek), header["nonce"], header["wrapped"], header["prefix"])
    footer_key = hkdf_sha512(master, header["archive_id"], b"NXC-v1/footer")

    footer_offset = 600
    footer_header = bytes(raw[footer_offset:footer_offset + 76])
    record = unpack_record(footer_header, footer_offset, footer_offset + 76)
    encrypted = bytes(raw[record.payload_offset:record.payload_offset + record.payload_length + 16])
    footer = json.loads(aead_decrypt(
        footer_key, record.nonce, encrypted, header["prefix"] + footer_header
    ))
    footer[field] = bad_value
    replacement = aead_encrypt(
        footer_key, record.nonce, canonical_json(footer), header["prefix"] + footer_header
    )
    assert len(replacement) == record.payload_length + 16
    raw[record.payload_offset:record.payload_offset + len(replacement)] = replacement

    damaged = tmp_path / f"footer-{field}.nxc"
    damaged.write_bytes(raw)
    with pytest.raises(ArchiveError, match="FOOTER fields do not match scanned archive"):
        inspect_archive(damaged, PASSWORD)



def _make_symlink_or_skip(link, target, *, target_is_directory=False):
    try:
        os.symlink(target, link, target_is_directory=target_is_directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation unavailable on this platform: {exc}")


def test_extract_rejects_symlink_destination_root(tmp_path, sample):
    archive = tmp_path / "symlink-root.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    outside = tmp_path / "outside"
    outside.mkdir()
    destination = tmp_path / "linked-out"
    _make_symlink_or_skip(destination, outside, target_is_directory=True)

    with pytest.raises(ArchiveError, match="destination path contains a symlink|destination must be a real directory"):
        extract_archive(archive, destination, PASSWORD)
    assert list(outside.iterdir()) == []


def test_extract_rejects_symlinked_parent_inside_destination(tmp_path, sample):
    archive = tmp_path / "symlink-parent.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    destination = tmp_path / "out"
    destination.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (destination / "source").mkdir()
    # Replace the expected nested directory with a link to a location outside root.
    (destination / "source").rmdir()
    _make_symlink_or_skip(destination / "source", outside, target_is_directory=True)

    with pytest.raises(ArchiveError, match="refusing to overwrite existing path|unsafe extraction parent"):
        extract_archive(archive, destination, PASSWORD)
    assert list(outside.iterdir()) == []


def test_extract_rejects_dangling_symlink_destination_root(tmp_path, sample):
    archive = tmp_path / "dangling-root.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    destination = tmp_path / "dangling-out"
    _make_symlink_or_skip(destination, tmp_path / "does-not-exist", target_is_directory=True)

    with pytest.raises(ArchiveError, match="destination path contains a symlink|destination must be a real directory"):
        extract_archive(archive, destination, PASSWORD)
    assert destination.is_symlink()



def test_extract_rejects_symlinked_destination_ancestor(tmp_path, sample):
    archive = tmp_path / "symlink-ancestor.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    outside = tmp_path / "outside"
    outside.mkdir()
    linked_parent = tmp_path / "linked-parent"
    _make_symlink_or_skip(linked_parent, outside, target_is_directory=True)
    destination = linked_parent / "out"

    with pytest.raises(ArchiveError, match="destination path contains a symlink"):
        extract_archive(archive, destination, PASSWORD)
    assert list(outside.iterdir()) == []


def test_extract_rejects_dangling_symlinked_destination_ancestor(tmp_path, sample):
    archive = tmp_path / "dangling-ancestor.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    linked_parent = tmp_path / "dangling-parent"
    _make_symlink_or_skip(linked_parent, tmp_path / "missing-target", target_is_directory=True)
    destination = linked_parent / "out"

    with pytest.raises(ArchiveError, match="destination path contains a symlink"):
        extract_archive(archive, destination, PASSWORD)
    assert not (tmp_path / "missing-target").exists()



@pytest.mark.skipif(os.name != "nt", reason="Windows junction coverage")
def test_extract_rejects_junction_destination_ancestor(tmp_path, sample):
    archive = tmp_path / "junction-ancestor.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    outside = tmp_path / "outside"
    outside.mkdir()
    junction = tmp_path / "junction-parent"
    result = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0 or not os.path.lexists(junction):
        pytest.skip(f"junction creation unavailable: {result.stderr or result.stdout}")
    destination = junction / "out"

    with pytest.raises(ArchiveError, match="symlink or reparse point"):
        extract_archive(archive, destination, PASSWORD)
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name != "nt", reason="Windows junction coverage")
def test_extract_rejects_junction_destination_root(tmp_path, sample):
    archive = tmp_path / "junction-root.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    outside = tmp_path / "outside"
    outside.mkdir()
    destination = tmp_path / "junction-out"
    result = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(destination), str(outside)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0 or not os.path.lexists(destination):
        pytest.skip(f"junction creation unavailable: {result.stderr or result.stdout}")

    with pytest.raises(ArchiveError, match="symlink or reparse point"):
        extract_archive(archive, destination, PASSWORD)
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="directory-handle extraction is POSIX-only")
def test_extract_parent_swap_after_open_does_not_redirect_file(tmp_path, sample, monkeypatch):
    import nxc.archive as archive_module

    archive = tmp_path / "parent-swap.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    destination = tmp_path / "out"
    outside = tmp_path / "outside"
    outside.mkdir()
    moved_parent = tmp_path / "detached-source"

    original_read_data = archive_module._read_data
    swapped = False

    def swap_parent_after_open(f, h, rec, key):
        nonlocal swapped
        if not swapped:
            # _read_data is reached only after extraction has opened the
            # parent directory descriptor for this output file.
            os.rename(destination / "source", moved_parent)
            os.symlink(outside, destination / "source", target_is_directory=True)
            swapped = True
        return original_read_data(f, h, rec, key)

    monkeypatch.setattr(archive_module, "_read_data", swap_parent_after_open)

    with pytest.raises(ArchiveError, match="unsafe extraction directory"):
        extract_archive(archive, destination, PASSWORD)

    assert swapped
    assert list(outside.iterdir()) == []
    # The first file was published into the directory that was opened before
    # its pathname was replaced, not into the symlink target.
    assert (moved_parent / "hello.txt").is_file()
    assert (moved_parent / "hello.txt").read_text(encoding="utf-8") == (
        "NXC round-trip test\n" * 1000
    )



@pytest.mark.skipif(os.name != "posix", reason="POSIX destination-root identity check")
def test_extract_rejects_destination_root_replacement_during_extraction(
    tmp_path, sample, monkeypatch
):
    import nxc.archive as archive_module

    archive = tmp_path / "root-swap.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    destination = tmp_path / "out"
    outside = tmp_path / "outside"
    outside.mkdir()
    moved_root = tmp_path / "detached-root"

    original_read_data = archive_module._read_data
    swapped = False

    def replace_root_after_open(f, h, rec, key):
        nonlocal swapped
        if not swapped:
            destination.rename(moved_root)
            os.symlink(outside, destination, target_is_directory=True)
            swapped = True
        return original_read_data(f, h, rec, key)

    monkeypatch.setattr(archive_module, "_read_data", replace_root_after_open)

    with pytest.raises(ArchiveError, match="extraction destination changed"):
        extract_archive(archive, destination, PASSWORD)

    assert swapped
    assert list(outside.iterdir()) == []
    # The opened root handle prevents redirection, but the detached directory
    # can still receive the in-flight file before the identity check aborts.
    extracted = moved_root / "source" / "hello.txt"
    assert extracted.is_file()
    assert extracted.read_text(encoding="utf-8") == "NXC round-trip test\n" * 1000



@pytest.mark.skipif(os.name != "posix", reason="POSIX no-follow symlink substitution")
def test_create_rejects_source_replaced_with_symlink_after_enumeration(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    source = tmp_path / "secret.txt"
    outside = tmp_path / "outside.txt"
    source.write_text("original", encoding="utf-8")
    outside.write_text("outside secret", encoding="utf-8")
    archive = tmp_path / "source-swap.nxc"

    original_open = archive_module._open_source_file
    swapped = False

    def replace_before_open(path, expected_identity):
        nonlocal swapped
        if not swapped:
            path.unlink()
            os.symlink(outside, path)
            swapped = True
        return original_open(path, expected_identity)

    monkeypatch.setattr(archive_module, "_open_source_file", replace_before_open)
    with pytest.raises(ArchiveError, match="unable to open source file safely|input changed"):
        create_archive(archive, [source], PASSWORD, kdf_profile=(65536, 2, 1))

    assert swapped
    assert not archive.exists()
    assert list(tmp_path.glob(".nxc-*.tmp")) == []



def test_create_rejects_regular_source_replacement_after_enumeration(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    source = tmp_path / "source.txt"
    replacement = tmp_path / "replacement.txt"
    source.write_text("original source", encoding="utf-8")
    replacement.write_text("different source", encoding="utf-8")
    archive = tmp_path / "regular-source-swap.nxc"

    original_open = archive_module._open_source_file
    swapped = False

    def replace_before_open(path, expected_identity):
        nonlocal swapped
        if not swapped:
            path.unlink()
            replacement.rename(path)
            swapped = True
        return original_open(path, expected_identity)

    monkeypatch.setattr(archive_module, "_open_source_file", replace_before_open)
    with pytest.raises(ArchiveError, match="input changed during archive creation"):
        create_archive(archive, [source], PASSWORD, kdf_profile=(65536, 2, 1))

    assert swapped
    assert not archive.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX open-file mutation check")
def test_create_rejects_source_modified_while_being_read(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    source = tmp_path / "changing.bin"
    source.write_bytes(b"A" * (1024 * 1024))
    archive = tmp_path / "changing-source.nxc"
    original_compress = archive_module.zstd_codec.compress
    changed = False

    def mutate_after_read(data, level=3):
        nonlocal changed
        if not changed:
            source.write_bytes(b"B" * (1024 * 1024))
            changed = True
        return original_compress(data, level)

    monkeypatch.setattr(archive_module.zstd_codec, "compress", mutate_after_read)
    with pytest.raises(ArchiveError, match="input changed while being archived"):
        create_archive(archive, [source], PASSWORD, kdf_profile=(65536, 2, 1))

    assert changed
    assert not archive.exists()



@pytest.mark.skipif(os.name != "posix", reason="POSIX directory-handle source traversal")
def test_create_rejects_symlink_inside_source_tree(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside data", encoding="utf-8")
    os.symlink(outside, source / "linked")

    with pytest.raises(ArchiveError, match="special files and symlinks"):
        create_archive(tmp_path / "symlink-tree.nxc", [source], PASSWORD,
                       kdf_profile=(65536, 2, 1))
    assert not (tmp_path / "symlink-tree.nxc").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory-handle source traversal")
def test_create_does_not_follow_directory_replaced_by_symlink_during_walk(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    source = tmp_path / "source"
    nested = source / "nested"
    nested.mkdir(parents=True)
    (nested / "inside.txt").write_text("inside", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside secret", encoding="utf-8")
    detached = tmp_path / "detached"
    archive = tmp_path / "directory-swap.nxc"

    original_open = archive_module.os.open
    swapped = False

    def swap_before_child_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if path == "nested" and kwargs.get("dir_fd") is not None and not swapped:
            nested.rename(detached)
            os.symlink(outside, nested, target_is_directory=True)
            swapped = True
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(archive_module.os, "open", swap_before_child_open)
    with pytest.raises(ArchiveError, match="source directory changed during archive enumeration"):
        create_archive(archive, [source], PASSWORD, kdf_profile=(65536, 2, 1))

    assert swapped
    assert not archive.exists()



@pytest.mark.skipif(os.name != "nt", reason="Windows source junction coverage")
def test_create_rejects_junction_inside_source_tree(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("outside data", encoding="utf-8")
    junction = source / "linked"
    result = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0 or not os.path.lexists(junction):
        pytest.skip(f"junction creation unavailable: {result.stderr or result.stdout}")

    with pytest.raises(ArchiveError, match="symlinks are not supported|special files and symlinks|symlinks and special files are not supported"):
        create_archive(tmp_path / "junction-source.nxc", [source], PASSWORD,
                       kdf_profile=(65536, 2, 1))
    assert not (tmp_path / "junction-source.nxc").exists()



@pytest.mark.skipif(os.name != "posix", reason="POSIX directory-handle output publication")
def test_create_rejects_symlinked_output_parent(tmp_path, sample):
    outside = tmp_path / "outside"
    outside.mkdir()
    linked_parent = tmp_path / "linked-output"
    os.symlink(outside, linked_parent, target_is_directory=True)

    with pytest.raises(ArchiveError, match="output parent is missing or contains a symlink"):
        create_archive(linked_parent / "archive.nxc", [sample], PASSWORD,
                       kdf_profile=(65536, 2, 1))
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX no-follow output checks")
def test_create_refuses_symlink_at_output_leaf(tmp_path, sample):
    outside = tmp_path / "outside.nxc"
    outside.write_bytes(b"preserve this file")
    output = tmp_path / "archive.nxc"
    os.symlink(outside, output)

    with pytest.raises(ArchiveError, match="output already exists"):
        create_archive(output, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    assert outside.read_bytes() == b"preserve this file"



@pytest.mark.skipif(os.name != "nt", reason="Windows output junction coverage")
def test_create_rejects_junctioned_output_parent(tmp_path, sample):
    outside = tmp_path / "outside"
    outside.mkdir()
    junction = tmp_path / "junction-output"
    result = subprocess.run(
        ["cmd.exe", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0 or not os.path.lexists(junction):
        pytest.skip(f"junction creation unavailable: {result.stderr or result.stdout}")

    with pytest.raises(ArchiveError, match="output parent contains a symlink or reparse point"):
        create_archive(junction / "archive.nxc", [sample], PASSWORD,
                       kdf_profile=(65536, 2, 1))
    assert list(outside.iterdir()) == []



def test_create_input_budget_rejects_aggregate_size_over_limit():
    from nxc.archive import _validate_input_limits, MAX_LOCAL_EXTRACT_BYTES

    entries = [
        ("oversized.bin", Path("oversized.bin"), "file",
         (1, 2, MAX_LOCAL_EXTRACT_BYTES + 1, 3))
    ]
    with pytest.raises(ArchiveError, match="local 1 TiB archive budget"):
        _validate_input_limits(entries)


def test_create_input_budget_accepts_exact_aggregate_limit():
    from nxc.archive import _validate_input_limits, MAX_LOCAL_EXTRACT_BYTES

    entries = [
        ("large.bin", Path("large.bin"), "file",
         (1, 2, MAX_LOCAL_EXTRACT_BYTES, 3))
    ]
    _validate_input_limits(entries)



def test_extract_is_atomic_per_file_not_per_archive(tmp_path, sample):
    from nxc.format import RECORD_SIZE

    archive = tmp_path / "later-file-tampered.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))
    manifest = inspect_archive(archive, PASSWORD)
    later = next(item for item in manifest["files"]
                 if item["path"] == "source/sub/large.bin")
    first_chunk_offset = int(later["chunks"][0]["offset"])

    raw = bytearray(archive.read_bytes())
    raw[first_chunk_offset + RECORD_SIZE] ^= 0x01
    archive.write_bytes(raw)

    destination = tmp_path / "partial-out"
    with pytest.raises(ArchiveError):
        extract_archive(archive, destination, PASSWORD)

    # Earlier files may already be published when a later file fails.
    assert (destination / "source" / "hello.txt").read_text(encoding="utf-8") == (
        "NXC round-trip test\n" * 1000
    )
    # The file whose authentication failed is never published.
    assert not (destination / "source" / "sub" / "large.bin").exists()



@pytest.mark.skipif(os.name != "posix", reason="POSIX directory-handle output publication")
def test_create_rejects_output_parent_swap_after_open(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    source = tmp_path / "input.txt"
    source.write_text("archive source payload", encoding="utf-8")
    output_parent = tmp_path / "output-parent"
    output_parent.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    moved_parent = tmp_path / "detached-output"
    output = output_parent / "archive.nxc"

    original_compress = archive_module.zstd_codec.compress
    swapped = False

    def swap_parent_during_write(data, level=3):
        nonlocal swapped
        if not swapped:
            output_parent.rename(moved_parent)
            os.symlink(outside, output_parent, target_is_directory=True)
            swapped = True
        return original_compress(data, level)

    monkeypatch.setattr(archive_module.zstd_codec, "compress", swap_parent_during_write)
    with pytest.raises(ArchiveError, match="output parent changed during archive creation"):
        create_archive(output, [source], PASSWORD, kdf_profile=(65536, 2, 1))

    assert swapped
    assert not (moved_parent / "archive.nxc").exists()
    assert list(moved_parent.glob(".nxc-*.tmp")) == []
    assert list(outside.iterdir()) == []


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory fsync")
def test_extract_syncs_directory_entries_and_restored_metadata(tmp_path, sample, monkeypatch):
    import nxc.archive as archive_module

    archive = tmp_path / "directory-fsync.nxc"
    create_archive(archive, [sample], PASSWORD, kdf_profile=(65536, 2, 1))

    events = []
    real_fsync = os.fsync
    real_fchmod = os.fchmod
    real_utime = os.utime

    def descriptor_identity(fd):
        info = os.fstat(fd)
        return (info.st_dev, info.st_ino), info.st_mode

    def recording_fsync(fd):
        identity, mode = descriptor_identity(fd)
        events.append(("fsync", identity, mode))
        return real_fsync(fd)

    def recording_fchmod(fd, mode):
        identity, file_mode = descriptor_identity(fd)
        events.append(("fchmod", identity, file_mode))
        return real_fchmod(fd, mode)

    def recording_utime(path, *args, **kwargs):
        if isinstance(path, int):
            identity, file_mode = descriptor_identity(path)
            events.append(("utime", identity, file_mode))
        return real_utime(path, *args, **kwargs)

    monkeypatch.setattr(os, "fsync", recording_fsync)
    monkeypatch.setattr(os, "fchmod", recording_fchmod)
    monkeypatch.setattr(os, "utime", recording_utime)

    destination = tmp_path / "durable-out"
    extract_archive(archive, destination, PASSWORD)

    directory_syncs = [
        event for event in events
        if event[0] == "fsync" and stat.S_ISDIR(event[2])
    ]
    assert directory_syncs
    # Every descriptor receiving restored mode/time metadata must be synced
    # after the final metadata operation on that same descriptor.
    metadata_inodes = {event[1] for event in events if event[0] in {"fchmod", "utime"}}
    for identity in metadata_inodes:
        metadata_positions = [
            index for index, event in enumerate(events)
            if event[1] == identity and event[0] in {"fchmod", "utime"}
        ]
        sync_positions = [
            index for index, event in enumerate(events)
            if event[1] == identity and event[0] == "fsync"
        ]
        assert sync_positions and max(sync_positions) > max(metadata_positions)


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory fsync")
def test_directory_fsync_failure_is_reported(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    directory_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        def fail_fsync(_fd):
            raise OSError("simulated directory fsync failure")

        monkeypatch.setattr(os, "fsync", fail_fsync)
        with pytest.raises(ArchiveError, match="unable to confirm test directory durability"):
            archive_module._fsync_directory(directory_fd, "test directory")
    finally:
        os.close(directory_fd)


@pytest.mark.skipif(os.name != "posix", reason="POSIX archive output directory fsync")
def test_create_syncs_archive_output_parent_after_publication(tmp_path, sample, monkeypatch):
    import nxc.archive as archive_module

    calls = []
    original = archive_module._fsync_directory

    def recording(directory_fd, description):
        calls.append(description)
        return original(directory_fd, description)

    monkeypatch.setattr(archive_module, "_fsync_directory", recording)
    output = tmp_path / "synced-output.nxc"
    create_archive(output, [sample], PASSWORD, kdf_profile=(65536, 2, 1))

    assert "archive output parent after publication" in calls



def test_create_input_budget_rejects_excessive_entry_count():
    from nxc.archive import _validate_input_limits, MAX_LOCAL_ENTRIES

    entry = ("dir", Path("dir"), "directory", (1, 2, 0, 3))
    entries = [entry] * (MAX_LOCAL_ENTRIES + 1)
    with pytest.raises(ArchiveError, match="local file-count limit"):
        _validate_input_limits(entries)



def test_manifest_reader_rejects_excessive_entry_count():
    from nxc.archive import _validate_manifest, MAX_LOCAL_ENTRIES

    manifest = {
        "schema": 1,
        "archive_id": bytes(16).hex(),
        "files": [None] * (MAX_LOCAL_ENTRIES + 1),
    }
    with pytest.raises(ArchiveError, match="file-count limit exceeded"):
        _validate_manifest(manifest, bytes(16), [])



def test_manifest_rejects_special_permission_bits():
    from nxc.archive import _validate_manifest

    manifest = {
        "schema": 1,
        "archive_id": bytes(16).hex(),
        "files": [{
            "id": "01" * 16,
            "path": "payload.bin",
            "kind": "file",
            "size": "0",
            "mtime_ns": None,
            "mode": 0o4755,
            "chunks": [],
        }],
    }
    with pytest.raises(ArchiveError, match="invalid mode"):
        _validate_manifest(manifest, bytes(16), [])



@pytest.mark.skipif(os.name != "posix", reason="POSIX special permission bit coverage")
def test_create_strips_special_permission_bits_from_manifest(tmp_path):
    source = tmp_path / "setuid-source"
    source.write_text("permission metadata", encoding="utf-8")
    os.chmod(source, 0o4755)
    if not (source.stat().st_mode & 0o4000):
        pytest.skip("filesystem did not retain the setuid bit")

    archive = tmp_path / "permission-bits.nxc"
    create_archive(archive, [source], PASSWORD, kdf_profile=(65536, 2, 1))
    manifest = inspect_archive(archive, PASSWORD)
    item = next(entry for entry in manifest["files"] if entry["kind"] == "file")
    assert item["mode"] == 0o755



def test_scan_data_record_budget_caps_plaintext_and_ciphertext_totals():
    from types import SimpleNamespace
    from nxc.archive import _accumulate_data_budget, MAX_LOCAL_EXTRACT_BYTES

    exact = SimpleNamespace(
        plain_length=MAX_LOCAL_EXTRACT_BYTES,
        payload_length=MAX_LOCAL_EXTRACT_BYTES,
    )
    assert _accumulate_data_budget(0, 0, exact) == (
        MAX_LOCAL_EXTRACT_BYTES, MAX_LOCAL_EXTRACT_BYTES
    )

    too_much_payload = SimpleNamespace(plain_length=1, payload_length=MAX_LOCAL_EXTRACT_BYTES + 1)
    with pytest.raises(ArchiveError, match="aggregate byte budget"):
        _accumulate_data_budget(0, 0, too_much_payload)

    too_much_plaintext = SimpleNamespace(plain_length=MAX_LOCAL_EXTRACT_BYTES + 1, payload_length=1)
    with pytest.raises(ArchiveError, match="aggregate byte budget"):
        _accumulate_data_budget(0, 0, too_much_plaintext)



@pytest.mark.skipif(os.name != "posix", reason="POSIX source metadata identity check")
def test_create_rejects_source_mode_change_after_enumeration(tmp_path, monkeypatch):
    import nxc.archive as archive_module

    source = tmp_path / "mode-change.txt"
    source.write_text("source metadata", encoding="utf-8")
    archive = tmp_path / "mode-change.nxc"
    original_open = archive_module._open_source_file
    changed = False

    def chmod_before_open(path, expected_identity):
        nonlocal changed
        if not changed:
            path.chmod(0o600)
            changed = True
        return original_open(path, expected_identity)

    monkeypatch.setattr(archive_module, "_open_source_file", chmod_before_open)
    with pytest.raises(ArchiveError, match="input changed during archive creation"):
        create_archive(archive, [source], PASSWORD, kdf_profile=(65536, 2, 1))

    assert changed
    assert not archive.exists()
    assert list(tmp_path.glob(".nxc-*.tmp")) == []
