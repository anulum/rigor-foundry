# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests for the question whether a path names something
"""Verify that a path in a folder without access is never taken for an absent one."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_inventory import load_git_inventory
from rigor_foundry.path_presence import entry_exists
from tools._repository import visible_files


def test_an_entry_exists_when_its_folder_holds_the_name(tmp_path: Path) -> None:
    """A file, a folder and a broken link are there; a name that nobody made is not."""
    (tmp_path / "file").write_text("text", encoding="utf-8")
    (tmp_path / "folder").mkdir()
    (tmp_path / "broken").symlink_to(tmp_path / "nothing")
    names = ("file", "folder", "broken", "nothing", "nothing/below", "file/below")
    assert [name for name in names if entry_exists(tmp_path / name)] == [
        "file",
        "folder",
        "broken",
    ]


def _kinds(root: Path) -> dict[str, str]:
    """Return what the inventory says of every tracked file."""
    return {item.path: item.content_kind for item in load_git_inventory(root).files}


def _listed(root: Path) -> dict[str, str]:
    """Return the files that the repository's own guards judge."""
    return {path.as_posix(): "text" for path in visible_files(root)}


@pytest.mark.parametrize("read", [_kinds, _listed])
def test_a_file_in_a_folder_without_access_is_not_reported_as_deleted(
    read: Callable[[Path], dict[str, str]], tmp_path: Path
) -> None:
    """The reading is refused; an account that may read everything gets the file itself.

    A system or an account that ignores the access of a folder reads the file, which is as good.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("locked/draws.py", "VALUE = 1\n")
    repository.commit()
    locked = repository.root / "locked"
    locked.chmod(0)
    try:
        observed = read(repository.root).get("locked/draws.py", "left out")
    except PermissionError as error:
        observed = f"refused {Path(error.filename).name}"
    finally:
        locked.chmod(0o700)
    assert observed in {"refused draws.py", "text"}
