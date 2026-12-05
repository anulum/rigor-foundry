# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — editor host launch input binding tests
"""Admit only single-link executables and an alias-free temporary root, then bind them."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tools.bind_editor_launch_inputs import (
    bind_git,
    create_temporary_root,
    create_test_python,
    environment_lines,
    exact_path,
    single_link_executable,
)

ROOT = Path(__file__).resolve().parents[1]


def _executable(path: Path) -> Path:
    """Write a real executable shell script at ``path`` and return it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def test_a_regular_file_with_one_link_is_admitted(tmp_path: Path) -> None:
    """A newly written file has one link and is returned unchanged."""
    tool = _executable(tmp_path / "tool")
    assert single_link_executable(tool, "tool") == tool


def test_a_second_hard_link_is_refused_with_its_count(tmp_path: Path) -> None:
    """Both names of a hard-linked file are refused, and the refusal names the count."""
    tool = _executable(tmp_path / "tool")
    os.link(tool, tmp_path / "alias")
    for name in ("tool", "alias"):
        with pytest.raises(ValueError, match="has 2 links"):
            single_link_executable(tmp_path / name, "Git")


@pytest.mark.parametrize("kind", ["symbolic-link", "directory"])
def test_a_symbolic_link_or_directory_is_refused(tmp_path: Path, kind: str) -> None:
    """Only a regular file is admitted; a link to one is not.

    Parameters
    ----------
    tmp_path : Path
        Owned directory for the real objects.
    kind : str
        The object written in place of a regular file.
    """
    candidate = tmp_path / "candidate"
    if kind == "symbolic-link":
        candidate.symlink_to(_executable(tmp_path / "target"))
    else:
        candidate.mkdir()
    with pytest.raises(ValueError, match="is not a regular file"):
        single_link_executable(candidate, "Git")


def test_git_is_taken_from_the_search_path_only_when_single_link(tmp_path: Path) -> None:
    """The first ``git`` on the path is bound; once hard-linked, it is refused."""
    first = _executable(tmp_path / "first" / "git")
    _executable(tmp_path / "second" / "git")
    search_path = os.pathsep.join([str(first.parent), str(tmp_path / "second")])
    assert bind_git(search_path) == first
    os.link(first, tmp_path / "first" / "git-builtin")
    with pytest.raises(ValueError, match=r"Git .* has 2 links"):
        bind_git(search_path)


def test_exact_path_returns_the_real_spelling_and_refuses_an_alias(tmp_path: Path) -> None:
    """A real path comes back as it is; a path through a linked directory is refused."""
    real = _executable(tmp_path / "real" / "tool")
    assert exact_path(real, "tool") == real
    (tmp_path / "alias").symlink_to(tmp_path / "real", target_is_directory=True)
    with pytest.raises(ValueError, match=r"tool .* through an alias of"):
        exact_path(tmp_path / "alias" / "tool", "tool")
    with pytest.raises(FileNotFoundError):
        exact_path(tmp_path / "real" / "missing", "tool")


def test_git_reached_through_a_linked_directory_is_refused(tmp_path: Path) -> None:
    """The editor refuses a directory alias, so Git found through one is not bound."""
    _executable(tmp_path / "real" / "git")
    (tmp_path / "alias").symlink_to(tmp_path / "real", target_is_directory=True)
    with pytest.raises(ValueError, match=r"Git .* through an alias of"):
        bind_git(str(tmp_path / "alias"))


def test_a_missing_git_is_refused(tmp_path: Path) -> None:
    """A path with no ``git`` on it binds nothing."""
    with pytest.raises(ValueError, match="no git executable"):
        bind_git(str(tmp_path))


def test_the_test_python_is_a_new_single_link_environment_with_pip(tmp_path: Path) -> None:
    """The interpreter is a copy with one link, and it can import pip."""
    interpreter = create_test_python(tmp_path / "python")
    assert interpreter.lstat().st_nlink == 1
    assert not interpreter.is_symlink()
    imported = subprocess.run(
        [str(interpreter), "-c", "import pip, sys; print(sys.prefix)"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert Path(imported.stdout.strip()) == tmp_path / "python"
    with pytest.raises(FileExistsError):
        create_test_python(tmp_path / "python")


def test_the_temporary_root_must_be_new_absolute_and_alias_free(tmp_path: Path) -> None:
    """A new directory is admitted; a relative, existing or aliased one is refused."""
    admitted = tmp_path / "temporary"
    assert create_temporary_root(admitted) == admitted
    with pytest.raises(FileExistsError):
        create_temporary_root(admitted)
    with pytest.raises(ValueError, match="is not absolute"):
        create_temporary_root(Path("relative-temporary"))
    (tmp_path / "alias").symlink_to(tmp_path / "real", target_is_directory=True)
    (tmp_path / "real").mkdir()
    with pytest.raises(ValueError, match="through an alias"):
        create_temporary_root(tmp_path / "alias" / "temporary")


def test_the_bindings_name_each_input_once_and_refuse_a_line_break(tmp_path: Path) -> None:
    """The four environment lines are exact, and a forged line is refused."""
    git, python, temporary = tmp_path / "git", tmp_path / "python", tmp_path / "temporary"
    assert environment_lines(git, python, temporary) == [
        f"RIGOR_FOUNDRY_GIT={git}",
        f"RIGOR_FOUNDRY_TEST_PYTHON={python}",
        f"TMP={temporary}",
        f"TEMP={temporary}",
    ]
    for forged in ("\nRIGOR_FOUNDRY_CLI=other", "\rother"):
        with pytest.raises(ValueError, match="RIGOR_FOUNDRY_GIT value contains a line break"):
            environment_lines(Path(str(git) + forged), python, temporary)


def _bind(tmp_path: Path, search_path: str) -> subprocess.CompletedProcess[str]:
    """Run the real command with ``search_path`` as its only ``PATH``."""
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.bind_editor_launch_inputs",
            str(tmp_path / "temporary"),
            str(tmp_path / "python"),
            str(tmp_path / "github-env"),
        ],
        cwd=ROOT,
        env={**os.environ, "PATH": search_path, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_command_appends_every_binding_after_admitting_all(tmp_path: Path) -> None:
    """The real command binds Git, the test Python and the temporary root together."""
    git = _executable(tmp_path / "bin" / "git")
    (tmp_path / "github-env").write_text("EARLIER=kept\n", encoding="utf-8")
    completed = _bind(tmp_path, str(git.parent))
    assert completed.returncode == 0, completed.stderr
    python = tmp_path / "python" / "bin" / "python"
    assert (tmp_path / "github-env").read_text(encoding="utf-8").splitlines() == [
        "EARLIER=kept",
        f"RIGOR_FOUNDRY_GIT={git}",
        f"RIGOR_FOUNDRY_TEST_PYTHON={python}",
        f"TMP={tmp_path / 'temporary'}",
        f"TEMP={tmp_path / 'temporary'}",
    ]
    assert f"{git}: 1 link" in completed.stdout
    assert f"{python}: 1 link" in completed.stdout


def test_the_command_binds_nothing_when_git_is_refused(tmp_path: Path) -> None:
    """A multi-link Git fails the command before any environment or binding is written."""
    git = _executable(tmp_path / "bin" / "git")
    os.link(git, tmp_path / "bin" / "git-builtin")
    completed = _bind(tmp_path, str(git.parent))
    assert completed.returncode == 1
    assert "cannot bind the editor launch inputs: Git" in completed.stderr
    assert "has 2 links" in completed.stderr
    assert not (tmp_path / "github-env").exists()
    assert not (tmp_path / "python").exists()
    assert not (tmp_path / "temporary").exists()
