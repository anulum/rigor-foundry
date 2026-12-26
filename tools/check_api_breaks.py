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
from tools.check_changelog import FRAGMENTS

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


def _major(pyproject: str) -> str:
    """Return the major version that a project declares."""
    return str(tomllib.loads(pyproject)["project"]["version"]).partition(".")[0]


def api_reports(root: Path, base: str) -> tuple[str, ...]:
    """Return every break since the base that is not allowed.

    Parameters
    ----------
    root : Path
        The repository.
    base : str
        The commit whose package callers use now.

    Returns
    -------
    tuple[str, ...]
        One line per break; empty when the callers are safe or told.

    Raises
    ------
    RepositoryError
        If the base cannot be read.
    """
    with tempfile.TemporaryDirectory(prefix="rigor-api-") as scratch:
        old = _base_package(root, base, Path(scratch))
        breaks = [
            item.as_dict() for item in griffe.find_breaking_changes(old, _load(root / "src"))
        ]
        stable = {
            path
            for name in STABLE_PUBLIC_API & old.members.keys()
            for path in (f"{PACKAGE}.{name}", old[name].canonical_path)
        }
    before = text_at(root, base, "pyproject.toml") or ""
    after = (root / "pyproject.toml").read_text(encoding="utf-8")
    same_major = _major(before) == _major(after)
    text = _declaring_text(root, base)
    reports = []
    for item in breaks:
        path = str(item["object_path"])
        what = f"{path}: {item['kind']}: {item['old_value']} -> {item['new_value']}"
        if same_major and any(path == name or path.startswith(f"{name}.") for name in stable):
            reports.append(f"{what}: a stable name breaks only with a new major version")
        elif not _is_declared(path, text):
            reports.append(f"{what}: name this path in a changed or removed fragment")
    return tuple(reports)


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
    try:
        reports = api_reports(arguments.root, arguments.base)
    except (RepositoryError, ValueError, griffe.GriffeError) as error:
        reports = (str(error),)
    if reports:
        print("\n".join(reports), file=sys.stderr)
        return 1
    print(f"No undeclared break of the Python API since {arguments.base}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
