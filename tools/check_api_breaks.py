# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — check of the Python API against a base commit
"""Refuse a break of the Python API that the changelog does not declare.

Griffe reads the package in a base commit and in the working tree and lists what breaks a
caller: a removed object, a parameter that became required, a changed default. Neither side
is imported, so none of its code runs.

- A name that the stable contract holds breaks only with a new major version.
- Every other break is declared by its full dotted path, in a ``changed`` or ``removed``
  fragment or in a line that the change adds to ``CHANGELOG.md``. The path of a module does
  not declare its members.
- A name that the newest release does not have breaks no caller of a release. It is named
  here and needs no declaration, because the notes of a release are read by its callers.

Comparison and declaration come from ``tools/check_api_breaks.py`` of SYNAPSE CHANNEL.
"""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Final

import griffe

from rigor_foundry.api_stability import STABLE_PUBLIC_API
from tools._repository import ROOT, RepositoryError, run
from tools.budget_record import text_at
from tools.check_changelog import FRAGMENTS, release_tag

PACKAGE: Final = "rigor_foundry"
_DECLARING: Final = ("*.changed.md", "*.removed.md")


def _load(source: Path) -> griffe.Module:
    """Read the package below ``source`` without importing it."""
    unread = f"{PACKAGE} is not a package in {source}"
    try:
        loaded = griffe.load(
            PACKAGE, search_paths=[source], allow_inspection=False, try_relative_path=False
        )
    except ModuleNotFoundError as error:
        raise RepositoryError(unread) from error
    if not isinstance(loaded, griffe.Module):  # pragma: no cover -- Griffe reads files as modules
        raise RepositoryError(unread)
    return loaded


def _base_package(root: Path, base: str, place: Path) -> griffe.Module:
    """Read the package of the base commit; the repository itself is only read."""
    place.mkdir()
    archive = place / "base.tar"
    made = run(
        "git", "archive", "--format=tar", f"--output={archive}", base, "--", "src", cwd=root
    )
    if made.returncode != 0:
        raise RepositoryError(f"cannot read the base {base}: {made.stderr.strip()}")
    with tarfile.open(archive, mode="r:") as files:
        files.extractall(place, filter="data")
    return _load(place / "src")


def _declaring_text(root: Path, base: str) -> str:
    """Return the text of the change that can declare a break."""
    folder = root / FRAGMENTS
    parts = [
        path.read_text(encoding="utf-8")
        for pattern in _DECLARING
        for path in sorted(folder.glob(pattern))
    ]
    known = set((text_at(root, base, "CHANGELOG.md") or "").splitlines())
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8").splitlines()
    return "\n".join([*parts, *(line for line in changelog if line not in known)])


def _is_declared(path: str, text: str) -> bool:
    """Return whether the text names the whole dotted path; a full stop may follow it."""
    return re.search(rf"(?<![\w.]){re.escape(path)}(?!\w|\.\w)", text) is not None


def _version(pyproject: str) -> str:
    """Return the version that a project declares."""
    return str(tomllib.loads(pyproject)["project"]["version"])


def _holds(package: griffe.Module, path: str) -> bool:
    """Return whether the package has the object with this dotted path, inherited or not."""
    found: griffe.Object | griffe.Alias = package
    for name in path.split(".")[1:]:
        if name not in found.all_members:
            return False
        found = found.all_members[name]
    return True


def api_reports(root: Path, base: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return every break since the base that is not allowed, and those that no release has.

    Parameters
    ----------
    root : Path
        The repository.
    base : str
        The commit whose package callers use now.

    Returns
    -------
    tuple[tuple[str, ...], tuple[str, ...]]
        One line per break that is not allowed, none when the callers are safe or told; then
        one line per undeclared break of a name that the newest release does not have.

    Raises
    ------
    RepositoryError
        If the base cannot be read.
    """
    project = text_at(root, base, "pyproject.toml")
    if project is None:
        raise RepositoryError(f"the base {base} has no pyproject.toml")
    before = _version(project)
    after = _version((root / "pyproject.toml").read_text(encoding="utf-8"))
    tag = release_tag(root, before)
    text = _declaring_text(root, base)
    refused, unreleased = [], []
    with tempfile.TemporaryDirectory(prefix="rigor-api-") as scratch:
        old = _base_package(root, base, Path(scratch, "base"))
        released = _base_package(root, tag, Path(scratch, "release")) if tag else old
        breaks = [
            item.as_dict() for item in griffe.find_breaking_changes(old, _load(root / "src"))
        ]
        stable = {
            path
            for name in STABLE_PUBLIC_API & old.members.keys()
            for path in (f"{PACKAGE}.{name}", old[name].canonical_path)
        }
    same_major = before.partition(".")[0] == after.partition(".")[0]
    for item in breaks:
        path = str(item["object_path"])
        what = f"{path}: {item['kind']}: {item['old_value']} -> {item['new_value']}"
        if same_major and any(path == name or path.startswith(f"{name}.") for name in stable):
            refused.append(f"{what}: a stable name breaks only with a new major version")
        elif _is_declared(path, text):
            continue
        elif _holds(released, path):
            refused.append(f"{what}: name this path in a changed or removed fragment")
        else:
            unreleased.append(f"{what}: {tag} does not have this name")
    return tuple(refused), tuple(unreleased)


def main(argv: Sequence[str] | None = None) -> int:
    """Compare the API with a base commit.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        The arguments; ``None`` reads the command line.

    Returns
    -------
    int
        Zero when no break is left over; otherwise one.
    """
    parser = argparse.ArgumentParser(description="Compare the Python API with a base commit.")
    parser.add_argument("--base", default="HEAD", help="commit whose package callers use")
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args(argv)
    unreleased: tuple[str, ...] = ()
    try:
        reports, unreleased = api_reports(arguments.root, arguments.base)
    except (RepositoryError, ValueError, griffe.GriffeError) as error:
        reports = (str(error),)
    for line in unreleased:
        print(line)
    if reports:
        print("\n".join(reports), file=sys.stderr)
        return 1
    print(f"No undeclared break of the Python API since {arguments.base}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
