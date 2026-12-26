# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — dependency locks against their inputs
"""Compare every dependency lock with the input files that it was made from.

The installation and the advisory audit read the locks alone. When a change adds a package
to an input file and one of the locks is not made again, that environment lacks the package
and nothing says so. A lock names the input file behind each package that somebody asked
for, so the comparison needs neither the network nor a resolver.

One more difference stays unseen where a single environment holds every package: the job
that type-checks the tests installs only the locks in ``TYPE_CHECK_LOCKS``. These have to
hold each package that the tests ask for. ``pylock.toml`` is exported from the same locks.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from tools._repository import ROOT

FOLDER = "requirements"
TYPE_CHECK_LOCKS = tuple(f"{FOLDER}/{name}.txt" for name in ("ci", "provenance", "native"))
PIN = re.compile(r"(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)==(?P<version>[^\s;\\]+)")
_COMMENT = re.compile(r"(?:^|\s)#.*")
_ORIGIN = re.compile(r"^ +# +(?:via )?(?:-r|--override) (?P<path>\S+)$")
_OPTION = re.compile(r"--(?P<name>constraint|override)[= ](?P<path>\S+)")

Request = tuple[str, str]
"""The path of an input file and the name of a package that it asks for."""


def package(name: str) -> str:
    """Return the normalised form of a package name.

    Parameters
    ----------
    name : str
        The name as a file writes it.

    Returns
    -------
    str
        The name in lower case, with one hyphen for each run of ``-``, ``_`` and ``.``.
    """
    return re.sub(r"[-_.]+", "-", name).lower()


def read_input(root: Path, path: str) -> dict[Request, str]:
    """Return what an input file and the input files that it includes ask for.

    Parameters
    ----------
    root : Path
        The repository root.
    path : str
        The path of the input file.

    Returns
    -------
    dict[Request, str]
        The version of each package, under the file that names it.

    Raises
    ------
    ValueError
        If a line is neither an included file nor a package with an exact version.
    """
    asked: dict[Request, str] = {}
    for line in (root / path).read_text(encoding="utf-8").splitlines():
        text = _COMMENT.sub("", line).strip()
        if text.startswith("-r "):
            asked |= read_input(root, f"{FOLDER}/{text[3:].strip()}")
        elif text:
            pin = PIN.match(text)
            if pin is None:
                raise ValueError(f"{path}: needs an exact version: {text}")
            asked[path, package(pin["name"])] = pin["version"]
    return asked


def read_lock(root: Path, path: str) -> tuple[dict[str, str], set[Request], dict[str, str]]:
    """Return the packages of a lock, who asked for them, and what else shaped it.

    Parameters
    ----------
    root : Path
        The repository root.
    path : str
        The path of the lock.

    Returns
    -------
    tuple[dict[str, str], set[Request], dict[str, str]]
        The version of each package, the input files that the lock names for its packages,
        and each constraint or override file of its command with the option's name.
    """
    versions: dict[str, str] = {}
    named: set[Request] = set()
    options: dict[str, str] = {}
    current = ""
    for line in (root / path).read_text(encoding="utf-8").splitlines():
        pin = PIN.match(line)
        origin = _ORIGIN.match(line)
        if pin is not None:
            current = package(pin["name"])
            versions[current] = pin["version"]
        elif origin is not None:
            named.add((origin["path"], current))
        elif not versions:
            options |= {option["path"]: option["name"] for option in _OPTION.finditer(line)}
    return versions, named, options


def _differences(root: Path, lock: str, used: set[str]) -> list[str]:
    """Return the messages about one lock and add its input files to the used ones."""
    versions, named, options = read_lock(root, lock)
    asked: dict[Request, str] = {}
    for path in (
        lock.removesuffix(".txt") + ".in",
        *(path for path, option in options.items() if option == "override"),
    ):
        used.add(path)
        asked |= read_input(root, path)
    used |= {path for path, _ in asked}
    errors = [
        f"{lock}: {path} asks for {name}=={version}; make the lock again"
        for (path, name), version in sorted(asked.items())
        if versions.get(name) != version or (path, name) not in named
    ]
    errors += [
        f"{lock}: {path} does not ask for {name}; make the lock again"
        for path, name in sorted(named - asked.keys())
    ]
    for other in sorted(path for path, option in options.items() if option == "constraint"):
        errors += [
            f"{lock}: {name}=={versions[name]}, but {other} has {version}"
            for name, version in read_lock(root, other)[0].items()
            if versions.get(name, version) != version
        ]
    return errors


def type_check_errors(root: Path) -> list[str]:
    """Return each package of the tests that the job which type-checks them does not install.

    Parameters
    ----------
    root : Path
        The repository root.

    Returns
    -------
    list[str]
        One message per package that no lock in ``TYPE_CHECK_LOCKS`` holds.
    """
    installed = {name for lock in TYPE_CHECK_LOCKS for name in read_lock(root, lock)[0]}
    return [
        f"{path}: the job that type-checks the tests does not install {name}; "
        f"add it to {FOLDER}/ci.in"
        for path, name in sorted(read_input(root, f"{FOLDER}/test.in"))
        if name not in installed
    ]


def lock_errors(root: Path = ROOT) -> list[str]:
    """Return every difference between the locks and their inputs.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository root.

    Returns
    -------
    list[str]
        One message per package that a lock lacks, holds in another version or no longer
        needs, per version that differs from a constraint, and per input without a lock,
        then those of ``type_check_errors``.
    """
    errors: list[str] = []
    used: set[str] = set()
    for file in sorted((root / FOLDER).glob("*.txt")):
        errors += _differences(root, f"{FOLDER}/{file.name}", used)
    inputs = {f"{FOLDER}/{file.name}" for file in (root / FOLDER).glob("*.in")}
    errors += [f"{path}: no lock is made from it" for path in sorted(inputs - used)]
    return errors + type_check_errors(root)


def main(root: Path = ROOT) -> int:
    """Check every lock in the requirements folder.

    Parameters
    ----------
    root : Path, default=ROOT
        The repository root.

    Returns
    -------
    int
        0 when every lock fits its inputs, 1 when one departs, and 2 when a file cannot be
        read.
    """
    try:
        errors = lock_errors(root)
    except (OSError, ValueError) as exc:
        print(f"lock inputs: {exc}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"lock inputs: {error}", file=sys.stderr)
    if errors:
        return 1
    print("Every dependency lock fits its input files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
