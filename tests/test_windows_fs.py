import os
import subprocess

import pytest

from nxc.windows_fs import (
    create_child_directory,
    create_child_file,
    open_child_directory,
    open_directory,
    publish_file_link_in_parent,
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
