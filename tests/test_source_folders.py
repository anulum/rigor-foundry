# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of source files read through one open folder
"""Many source files of one folder are read through it, and a folder that moved is refused."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from rigor_foundry.source_capture import SourceFolders, read_source
from rigor_foundry.stable_reads import StableReadError

LIMIT = 1024


@pytest.fixture
def sources(tmp_path: Path) -> Path:
    """Write two folders with two files each and return the folder that holds both.

    Parameters
    ----------
    tmp_path : Path
        Owned directory of the test.
    """
    for folder in ("one", "two"):
        (tmp_path / folder).mkdir()
        for name in ("a.py", "b.py"):
            (tmp_path / folder / name).write_text(f"{folder} {name}\n", encoding="utf-8")
    return tmp_path


def _open_descriptors() -> int:
    """Return how many descriptors this process holds."""
    return len(os.listdir("/proc/self/fd"))


def _replace(folder: Path) -> None:
    """Put another folder with other content in the place of a folder."""
    folder.rename(folder.with_name("moved"))
    folder.mkdir()
    for name in ("a.py", "b.py"):
        (folder / name).write_text("another\n", encoding="utf-8")


def test_files_of_several_folders_keep_their_content_and_digest(sources: Path) -> None:
    """Each file gives what a read of its own gives, and no folder stays open."""
    before = _open_descriptors()
    with SourceFolders() as folders:
        for name in ("one/a.py", "one/b.py", "two/a.py", "one/a.py"):
            content = (sources / name).read_bytes()
            read = read_source(sources / name, maximum_bytes=LIMIT, folders=folders)
            assert read == read_source(sources / name, maximum_bytes=LIMIT)
            assert read.payload == content
            assert read.content_digest == hashlib.sha256(content).hexdigest()
            assert _open_descriptors() == before + 1
    assert _open_descriptors() == before


def test_a_folder_that_takes_the_place_gives_no_file(sources: Path) -> None:
    """The second file comes from the folder of the first, and the end refuses both."""
    before = _open_descriptors()
    with (
        pytest.raises(StableReadError, match="changed while being read") as refused,
        SourceFolders() as folders,
    ):
        read_source(sources / "one/a.py", maximum_bytes=LIMIT, folders=folders)
        _replace(sources / "one")
        read = read_source(sources / "one/b.py", maximum_bytes=LIMIT, folders=folders)
        assert read.payload == b"one b.py\n"
    assert refused.value.reason == "changed-while-read"
    assert _open_descriptors() == before


def test_a_file_elsewhere_asks_first_for_the_former_folder(sources: Path) -> None:
    """A folder that moved is refused before a file of the next folder is read."""
    before = _open_descriptors()
    with SourceFolders() as folders:
        read_source(sources / "one/a.py", maximum_bytes=LIMIT, folders=folders)
        _replace(sources / "one")
        with pytest.raises(StableReadError, match="changed while being read"):
            read_source(sources / "two/a.py", maximum_bytes=LIMIT, folders=folders)
        assert _open_descriptors() == before
        # The refused folder is forgotten, and the next read begins anew.
        assert read_source(sources / "two/a.py", maximum_bytes=LIMIT, folders=folders).payload == (
            b"two a.py\n"
        )


@pytest.mark.parametrize("instead", ["link", "nothing"])
def test_a_link_or_nothing_in_the_place_of_the_folder_refuses(sources: Path, instead: str) -> None:
    """A link to the very same folder is no answer, and neither is a missing one.

    Parameters
    ----------
    sources : Path
        The folder that holds both folders.
    instead : str
        What stands in the place of the folder.
    """
    before = _open_descriptors()
    with pytest.raises(OSError, match="one"), SourceFolders() as folders:
        read_source(sources / "one/a.py", maximum_bytes=LIMIT, folders=folders)
        (sources / "one").rename(sources / "moved")
        if instead == "link":
            (sources / "one").symlink_to(sources / "moved")
    assert _open_descriptors() == before


def test_an_error_of_the_caller_stays_the_error(sources: Path) -> None:
    """A moved folder does not hide why the caller stopped, and the folder is closed."""
    before = _open_descriptors()
    with pytest.raises(LookupError, match="the caller stops"), SourceFolders() as folders:
        read_source(sources / "one/a.py", maximum_bytes=LIMIT, folders=folders)
        _replace(sources / "one")
        raise LookupError("the caller stops")
    assert _open_descriptors() == before


def test_a_folder_behind_a_link_is_never_opened(sources: Path) -> None:
    """A link on the way to a folder refuses, also when another folder is open."""
    (sources / "link").symlink_to(sources / "two")
    with SourceFolders() as folders:
        read_source(sources / "one/a.py", maximum_bytes=LIMIT, folders=folders)
        with pytest.raises(OSError, match="link"):
            read_source(sources / "link/a.py", maximum_bytes=LIMIT, folders=folders)
        assert read_source(sources / "one/a.py", maximum_bytes=LIMIT, folders=folders).payload == (
            b"one a.py\n"
        )
