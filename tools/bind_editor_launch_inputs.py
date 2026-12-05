# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — single-link launch inputs for the editor host tests
"""Bind the Git, test Python and temporary root that the editor host tests launch from.

On Windows the editor starts only a native executable whose file has exactly one link, and
it refuses a path that names a directory through an alias. The tests launch Git and Python
and create files under the temporary root, so each input is checked before it is bound:

- **Git** is the ``git`` found on ``PATH``. It must have exactly one link; Git for Windows
  installs its ``mingw64`` executable with a link for every built-in command.
- **The test Python** is a new standard-library virtual environment with pip. Its
  interpreter is a copy, never a link or symbolic link, and must have exactly one link.
- **The temporary root** is a new directory whose real path is the path given, so no
  component is a short name, junction or symbolic link.

Every input is bound with the exact spelling of its real path. The editor compares the
final path the file system reports with the path it was given, character for character,
and Windows does not preserve a name's case through lookup: ``shutil.which`` returns
``git.EXE``, with ``PATHEXT``'s case, for the entry ``git.exe``.

Each bound value is written to the GitHub environment file, with its link count printed.
Nothing is bound unless every input is admitted.
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import sys
import venv
from collections.abc import Sequence
from pathlib import Path


def single_link_executable(path: Path, role: str) -> Path:
    """Return ``path`` when it is a regular file with exactly one link, or refuse it.

    Parameters
    ----------
    path : Path
        The executable to admit.
    role : str
        What the executable is for, named in a refusal.

    Returns
    -------
    Path
        ``path`` unchanged.

    Raises
    ------
    ValueError
        If ``path`` is a symbolic link or not a regular file, or has more than one link.
    """
    status = path.lstat()
    if not stat.S_ISREG(status.st_mode):
        raise ValueError(f"{role} {path} is not a regular file")
    if status.st_nlink != 1:
        raise ValueError(
            f"{role} {path} has {status.st_nlink} links; the editor launches only "
            "single-link executables"
        )
    return path


def exact_path(path: Path, role: str) -> Path:
    """Return the exact spelling of ``path``'s real path, or refuse a path that is an alias.

    Parameters
    ----------
    path : Path
        An existing absolute path.
    role : str
        What the path is for, named in a refusal.

    Returns
    -------
    Path
        The real path, spelled as the file system reports it. It differs from ``path`` at
        most in letter case.

    Raises
    ------
    FileNotFoundError
        If ``path`` does not exist.
    ValueError
        If ``path`` reaches its target through a short name, junction or symbolic link.
    """
    real = os.path.realpath(path, strict=True)
    if os.path.normcase(real) != os.path.normcase(str(path)):
        raise ValueError(f"{role} {path} is reached through an alias of {real}")
    return Path(real)


def bind_git(search_path: str) -> Path:
    """Return the single-link ``git`` that ``search_path`` resolves to.

    Parameters
    ----------
    search_path : str
        The ``PATH`` value to search.

    Returns
    -------
    Path
        The admitted Git executable, spelled as the file system reports it.

    Raises
    ------
    ValueError
        If no ``git`` is on ``search_path`` or the one found is not single-link.
    """
    found = shutil.which("git", path=search_path)
    if found is None:
        raise ValueError("no git executable is on PATH")
    return exact_path(single_link_executable(Path(found), "Git"), "Git")


def create_test_python(root: Path) -> Path:
    """Create a new virtual environment with pip at ``root`` and return its interpreter.

    Parameters
    ----------
    root : Path
        A directory that does not exist yet.

    Returns
    -------
    Path
        The environment's single-link interpreter.

    Raises
    ------
    FileExistsError
        If ``root`` already exists.
    ValueError
        If the interpreter is not a single-link regular file.
    """
    root.mkdir()
    venv.EnvBuilder(with_pip=True, symlinks=False).create(root)
    interpreter = root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    return exact_path(single_link_executable(interpreter, "test Python"), "test Python")


def create_temporary_root(path: Path) -> Path:
    """Create ``path`` and require that its real path is the path given.

    Parameters
    ----------
    path : Path
        An absolute directory that does not exist yet.

    Returns
    -------
    Path
        The real path, spelled as the file system reports it.

    Raises
    ------
    FileExistsError
        If ``path`` already exists.
    ValueError
        If ``path`` is relative, or reaches its directory through an alias.
    """
    if not path.is_absolute():
        raise ValueError(f"temporary root {path} is not absolute")
    path.mkdir()
    return exact_path(path, "temporary root")


def environment_lines(git: Path, python: Path, temporary: Path) -> list[str]:
    """Return the GitHub environment lines that bind the admitted inputs.

    Parameters
    ----------
    git : Path
        Admitted Git executable.
    python : Path
        Admitted test interpreter.
    temporary : Path
        Admitted temporary root, bound as both ``TMP`` and ``TEMP``.

    Returns
    -------
    list[str]
        One ``NAME=value`` line per binding.

    Raises
    ------
    ValueError
        If a value contains a line break, which would forge another binding.
    """
    bindings = {
        "RIGOR_FOUNDRY_GIT": git,
        "RIGOR_FOUNDRY_TEST_PYTHON": python,
        "TMP": temporary,
        "TEMP": temporary,
    }
    lines = []
    for name, value in bindings.items():
        text = str(value)
        if "\n" in text or "\r" in text:
            raise ValueError(f"{name} value contains a line break")
        lines.append(f"{name}={text}")
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    """Admit the three launch inputs, print them and append their bindings.

    Parameters
    ----------
    argv : Sequence[str] or None
        Command-line arguments; ``None`` reads the process arguments.

    Returns
    -------
    int
        ``0`` when every input is admitted and bound, ``1`` when one is refused.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("temporary_root", type=Path, help="new temporary directory")
    parser.add_argument("python_root", type=Path, help="new test Python environment")
    parser.add_argument("github_env", type=Path, help="GitHub environment file to append")
    arguments = parser.parse_args(argv)
    try:
        git = bind_git(os.environ.get("PATH", ""))
        python = create_test_python(arguments.python_root)
        temporary = create_temporary_root(arguments.temporary_root)
        lines = environment_lines(git, python, temporary)
    except (OSError, ValueError) as error:
        print(f"cannot bind the editor launch inputs: {error}", file=sys.stderr)
        return 1
    for path in (git, python):
        print(f"{path}: {path.lstat().st_nlink} link")
    print(f"{temporary}: real path")
    with arguments.github_env.open("a", encoding="utf-8") as stream:
        stream.writelines(line + "\n" for line in lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
