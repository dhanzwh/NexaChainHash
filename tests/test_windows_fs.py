import os
import subprocess

import pytest

from nxc.windows_fs import open_child_directory, open_directory


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows native handle APIs")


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
        with pytest.raises(ValueError, match="one ordinary path component"):
            open_child_directory(parent, name)


def test_open_child_directory_rejects_junction(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    junction = tmp_path / "junction"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(target)],
        check=True,
        capture_output=True,
        text=True,
    )

    with open_directory(tmp_path) as parent:
        with pytest.raises(OSError, match="reparse-point"):
            open_child_directory(parent, "junction")


def test_open_directory_rejects_junction_leaf(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    junction = tmp_path / "junction"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(target)],
        check=True,
        capture_output=True,
        text=True,
    )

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
