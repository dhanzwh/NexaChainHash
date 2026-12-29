import os
import subprocess

import pytest

from nxc.windows_fs import (
    create_child_directory,
    create_child_file,
    flush_file,
    open_child_directory,
    open_directory,
    open_directory_tree,
    publish_file_link_in_parent,
    write_all,
)


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native handle APIs")


def _make_junction(link, target):
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        check=True,
        capture_output=True,
        text=True,
    )


def test_open_child_directory_relative_to_parent_handle(tmp_path):
    root = tmp_path / "root"
    child = root / "child"
    child.mkdir(parents=True)

    with open_directory(root) as parent:
        with open_child_directory(parent, "child") as opened:
            assert opened.value


@pytest.mark.parametrize(
    "name",
    ["", ".", "..", "child/name", "child\\name", "child\x00name",
     "child:stream", "bad?name", "trailing.", "trailing "],
)
def test_open_child_directory_rejects_non_component_names(tmp_path, name):
    root = tmp_path / "root"
    root.mkdir()
    with open_directory(root) as parent:
        with pytest.raises(ValueError, match="path component"):
            open_child_directory(parent, name)


def test_open_child_directory_rejects_junction(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    junction = tmp_path / "junction"
    _make_junction(junction, target)

    with open_directory(tmp_path) as parent:
        with pytest.raises(OSError, match="reparse-point"):
            open_child_directory(parent, "junction")


def test_open_directory_rejects_junction_leaf(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    junction = tmp_path / "junction"
    _make_junction(junction, target)

    with pytest.raises(OSError, match="reparse-point"):
        open_directory(junction)


def test_directory_handle_close_is_idempotent(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    handle = open_directory(root)
    handle.close()
    handle.close()
    with pytest.raises(ValueError, match="closed"):
        _ = handle.value


def test_create_child_directory_is_relative_to_open_parent_after_path_swap(tmp_path):
    root = tmp_path / "root"
    detached = tmp_path / "detached"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()

    with open_directory(root) as parent:
        root.rename(detached)
        _make_junction(root, outside)
        with create_child_directory(parent, "created"):
            pass

    assert (detached / "created").is_dir()
    assert not (outside / "created").exists()


def test_create_child_file_and_relative_no_overwrite_link(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    existing = root / "existing.txt"
    existing.write_text("keep", encoding="utf-8")

    with open_directory(root) as parent:
        with create_child_file(parent, "temporary.txt") as temporary:
            with pytest.raises(OSError):
                publish_file_link_in_parent(temporary, "existing.txt")
            assert (root / "temporary.txt").is_file()
            assert existing.read_text(encoding="utf-8") == "keep"

        with create_child_file(parent, "staged.txt") as staged:
            publish_file_link_in_parent(staged, "published.txt")

    assert (root / "published.txt").is_file()
    assert not (root / "staged.txt").exists()

def test_publish_file_link_stays_in_open_parent_after_path_swap(tmp_path):
    root = tmp_path / "root"
    detached = tmp_path / "detached"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()

    with open_directory(root) as parent:
        root.rename(detached)
        _make_junction(root, outside)
        with create_child_file(parent, "staged.bin") as staged:
            publish_file_link_in_parent(staged, "published.bin")

    assert (detached / "published.bin").is_file()
    assert not (outside / "published.bin").exists()
    assert not (detached / "staged.bin").exists()

def test_open_directory_tree_walks_from_volume_root(tmp_path):
    nested = tmp_path / "parent" / "child"
    nested.mkdir(parents=True)
    with open_directory_tree(nested) as directory:
        with create_child_file(directory, "staged.bin") as staged:
            publish_file_link_in_parent(staged, "marker.bin")
    assert (nested / "marker.bin").is_file()


def test_open_directory_tree_rejects_reparse_ancestor(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link_parent = tmp_path / "link-parent"
    link_parent.mkdir()
    junction = link_parent / "junction"
    _make_junction(junction, target)
    with pytest.raises(OSError, match="reparse-point"):
        open_directory_tree(junction / "child")


def test_open_directory_tree_rejects_unc_paths():
    with pytest.raises(ValueError, match="local drive-letter"):
        open_directory_tree(r"\\server\share\folder")


def test_open_directory_tree_remains_anchored_after_root_path_swap(tmp_path, monkeypatch):
    import nxc.windows_fs as windows_fs

    root = tmp_path / "root"
    detached = tmp_path / "detached"
    outside = tmp_path / "outside"
    (root / "parent" / "child").mkdir(parents=True)
    (outside / "parent" / "child").mkdir(parents=True)

    original_open_child = windows_fs.open_child_directory
    swapped = False

    def open_and_swap(parent_handle, name, *, writable=True):
        nonlocal swapped
        opened = original_open_child(parent_handle, name, writable=writable)
        if name == root.name and not swapped:
            root.rename(detached)
            _make_junction(root, outside)
            swapped = True
        return opened

    monkeypatch.setattr(windows_fs, "open_child_directory", open_and_swap)
    with open_directory_tree(root / "parent" / "child") as leaf:
        with create_child_file(leaf, "staged.bin") as staged:
            publish_file_link_in_parent(staged, "marker.bin")

    assert swapped
    assert (detached / "parent" / "child" / "marker.bin").is_file()
    assert not (outside / "parent" / "child" / "marker.bin").exists()

def test_create_child_directory_and_file_do_not_overwrite(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    with open_directory(root) as parent:
        with create_child_directory(parent, "child"):
            pass
        with pytest.raises(OSError):
            create_child_directory(parent, "child")
        with create_child_file(parent, "file.bin"):
            pass
        with pytest.raises(OSError):
            create_child_file(parent, "file.bin")


def test_file_handle_close_is_idempotent(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    with open_directory(root) as parent:
        handle = create_child_file(parent, "staged.bin")
    handle.close()
    handle.close()
    with pytest.raises(ValueError, match="closed"):
        _ = handle.value


def test_publish_reports_temp_disposition_failure_after_link_created(tmp_path, monkeypatch):
    import nxc.windows_fs as windows_fs

    root = tmp_path / "root"
    root.mkdir()
    with open_directory(root) as parent:
        with create_child_file(parent, "staged.bin") as staged:
            api = windows_fs._load_api()
            monkeypatch.setattr(
                api["kernel32"], "SetFileInformationByHandle",
                lambda *_args: 0,
            )
            with pytest.raises(OSError, match="was published"):
                publish_file_link_in_parent(staged, "published.bin")
            assert (root / "published.bin").is_file()
            assert (root / "staged.bin").is_file()

def test_write_flush_and_publish_staged_file_handle(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    payload = bytes(range(256)) * 8192

    with open_directory(root) as parent:
        with create_child_file(parent, "staged.bin") as staged:
            write_all(staged, memoryview(payload))
            flush_file(staged)
            publish_file_link_in_parent(staged, "published.bin")

    assert (root / "published.bin").read_bytes() == payload
    assert not (root / "staged.bin").exists()


def test_write_all_accepts_empty_bytes_and_rejects_non_bytes(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    with open_directory(root) as parent:
        with create_child_file(parent, "empty.bin") as staged:
            write_all(staged, b"")
            with pytest.raises(TypeError, match="bytes-like"):
                write_all(staged, "not bytes")
            flush_file(staged)
    assert (root / "empty.bin").read_bytes() == b""
