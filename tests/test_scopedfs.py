"""Нативные файловые примитивы только на собственных временных объектах теста."""
import os

import pytest

from service import scopedfs as fs, winapi


@pytest.mark.parametrize("name", ["", ".", "..", "..\\other", "C:secret", "x/y", "name.", "x\0y"])
def test_scoped_name_cannot_escape_root(name):
    with pytest.raises(ValueError):
        fs.name_ok(name)


@pytest.mark.skipif(os.name != "nt", reason="Windows native handles")
def test_native_relative_read_list_create_rename_and_attributes(tmp_path):
    (tmp_path / "sample.exe").write_bytes(b"own fixture")
    (tmp_path / "nested").mkdir()
    with fs.owned(fs.open_directory(tmp_path)) as original, \
            fs.owned(fs.reopen(original, 1, directory=True)) as root:
        assert {entry["name"] for entry in fs.entries(root)} == {"sample.exe", "nested"}
        with fs.owned(fs.child(root, "sample.exe")) as handle, \
                fs.owned(fs.reopen(handle, fs.READ | 0x20000)) as reopened:
            assert fs.read(reopened, 100) == b"own fixture"
        with fs.owned(fs.child(root, "created.txt", fs.WRITE | fs.DELETE | 0x100, create=True,
                               owner_sid=winapi.current_sid())) as handle:
            assert winapi.handle_owner_sid(handle) == winapi.current_sid()
            fs.attributes(handle, 3)
            assert fs.info(handle).dwFileAttributes & 2
            fs.rename(handle, root, "renamed.txt")
            assert not (tmp_path / "created.txt").exists() and (tmp_path / "renamed.txt").exists()
            fs.delete(handle)
        assert not (tmp_path / "renamed.txt").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows native handles")
def test_native_reparse_child_is_not_followed(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("Symlink creation requires developer mode")
    with fs.owned(fs.open_directory(tmp_path)) as original, \
            fs.owned(fs.reopen(original, 1, directory=True)) as root, pytest.raises((OSError, ValueError)), \
            fs.owned(fs.child(root, "link", 1, directory=True)):
        pytest.fail("Reparse was followed")
