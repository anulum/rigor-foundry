# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the files of a Python tool
"""Read what is installed in a virtual environment, without starting a tool in it.

Every file is read from the disk and held against the ``RECORD`` of its distribution. An
installation whose code can come from outside the environment is refused, because its
files would not say what ran.
"""

from __future__ import annotations

import base64
import binascii
import configparser
import csv
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.metadata import Distribution, distributions
from pathlib import Path, PurePosixPath
from typing import Final

from .audit_primitives import canonical_digest, require_mapping
from .trusted_executable import open_trusted_executable, run_trusted_command

DISTRIBUTION_KIND: Final = "python-distribution"
_KEPT_METADATA: Final = frozenset({"METADATA", "WHEEL", "entry_points.txt"})
_SCRIPT_GROUPS: Final = ("console_scripts", "gui_scripts")
_FACTS: Final = (
    "import platform,sys,sysconfig;"
    "print(sys.implementation.name,platform.python_version(),sysconfig.get_platform(),sep='\\n')"
)


class EnvironmentRefused(ValueError):
    """The environment does not say by its files alone what runs in it."""


@dataclass(frozen=True)
class PythonEnvironment:
    """The content of one virtual environment.

    Attributes
    ----------
    implementation : str
        The interpreter's implementation, such as ``cpython``.
    python : str
        The interpreter's version.
    platform : str
        The platform as ``sysconfig.get_platform`` names it.
    distributions : tuple[dict[str, object], ...]
        Every distribution with its kind, name, version and files, sorted by name.
    unlisted : tuple[dict[str, str], ...]
        Every other file of the installation folder, sorted by path.
    """

    implementation: str
    python: str
    platform: str
    distributions: tuple[dict[str, object], ...]
    unlisted: tuple[dict[str, str], ...]

    def distribution(self, name: str) -> dict[str, object]:
        """Return one distribution by its normalised name."""
        for item in self.distributions:
            if item["name"] == name:
                return item
        raise EnvironmentRefused(f"{name} is not installed in the environment")

    def member(self, programs: dict[str, str]) -> dict[str, object]:
        """Return the ``environment`` member of a statement.

        Parameters
        ----------
        programs : dict[str, str]
            The SHA-256 of each program that the tool starts, by its name.

        Returns
        -------
        dict[str, object]
            The member; distributions are named by the digest of their files.
        """
        return {
            "kind": DISTRIBUTION_KIND,
            "implementation": self.implementation,
            "python": self.python,
            "platform": self.platform,
            "distributions": [
                {
                    "name": item["name"],
                    "version": item["version"],
                    "sha256": canonical_digest(item),
                }
                for item in self.distributions
            ],
            "programs": [{"name": name, "sha256": programs[name]} for name in sorted(programs)],
            "unlisted": [dict(item) for item in self.unlisted],
        }


def read_python_environment(prefix: Path) -> PythonEnvironment:
    """Return the content of the virtual environment at ``prefix``.

    Parameters
    ----------
    prefix : Path
        The folder that holds ``pyvenv.cfg``.

    Returns
    -------
    PythonEnvironment
        Its interpreter, distributions and other files.

    Raises
    ------
    EnvironmentRefused
        When the folder is no virtual environment, code can come from outside it, or a
        file is missing, a link, or not the one that was installed.
    """
    root = prefix.resolve()
    folder = _installation_folder(root)
    _refuse_outside_code(root, folder)
    found: dict[str, dict[str, object]] = {}
    claimed: set[Path] = set()
    for item in distributions(path=[str(folder)]):
        described, files = _distribution(item, root, folder)
        name = str(described["name"])
        if name in found:
            raise EnvironmentRefused(f"{name} is installed twice")
        found[name] = described
        claimed.update(files)
    unlisted = [
        {"path": path.relative_to(folder).as_posix(), "sha256": _sha256(path)}
        for path in _files(folder)
        if path not in claimed
    ]
    implementation, python, platform = _interpreter_facts(root)
    return PythonEnvironment(
        implementation=implementation,
        python=python,
        platform=platform,
        distributions=tuple(found[name] for name in sorted(found)),
        unlisted=tuple(sorted(unlisted, key=lambda item: item["path"])),
    )


def _installation_folder(root: Path) -> Path:
    """Return the one ``site-packages`` folder of a virtual environment."""
    settings = root / "pyvenv.cfg"
    if not settings.is_file():
        raise EnvironmentRefused(f"{root} is not a virtual environment")
    pairs = [line.partition("=")[::2] for line in _text(settings).splitlines()]
    # Python includes the system's packages when the setting is absent.
    if {
        value.strip().lower()
        for key, value in pairs
        if key.strip().lower() == "include-system-site-packages"
    } != {"false"}:
        raise EnvironmentRefused("the environment includes the system's packages")
    folders = {
        path.resolve()
        for pattern in ("lib/python*/site-packages", "lib64/python*/site-packages")
        for path in root.glob(pattern)
    }
    if len(folders) != 1:
        raise EnvironmentRefused(f"{root} has {len(folders)} installation folders, not one")
    folder = folders.pop()
    if not folder.is_relative_to(root):
        raise EnvironmentRefused("the installation folder lies outside the environment")
    return folder


def _refuse_outside_code(root: Path, folder: Path) -> None:
    """Refuse a path file that adds a folder outside the environment."""
    for path in sorted(folder.glob("*.pth")):
        for line in _text(path).splitlines():
            entry = line.rstrip()
            if not entry or entry.startswith(("#", "import ", "import\t")):
                continue
            if not (folder / entry).resolve().is_relative_to(root):
                raise EnvironmentRefused(f"{path.name} adds a folder outside the environment")


class _EntryPoints(configparser.ConfigParser):
    """Read ``entry_points.txt``, whose names keep their case, alike on every Python."""

    def optionxform(self, optionstr: str) -> str:
        """Return a name as it is written."""
        return optionstr


@dataclass(frozen=True)
class _Metadata:
    """What an installer wrote about one distribution."""

    name: str
    version: str
    editable: bool
    scripts: frozenset[str]
    rows: tuple[tuple[str, str], ...]


def _metadata(item: Distribution) -> _Metadata:
    """Return the metadata of one distribution; a RECORD that is missing has no rows."""
    try:
        (name,) = item.metadata.get_all("Name", [])
        (version,) = item.metadata.get_all("Version", [])
        origin = require_mapping(json.loads(item.read_text("direct_url.json") or "{}"), "origin")
        points = _EntryPoints(delimiters=("=",), interpolation=None)
        points.read_string(item.read_text("entry_points.txt") or "")
        return _Metadata(
            name=re.sub(r"[-_.]+", "-", name).lower(),
            version=version,
            editable=bool(require_mapping(origin.get("dir_info", {}), "dir_info").get("editable")),
            scripts=frozenset(
                script
                for group in _SCRIPT_GROUPS
                if points.has_section(group)
                for script in points.options(group)
            ),
            rows=tuple(
                (path, recorded)
                for path, recorded, _size in csv.reader(
                    (item.read_text("RECORD") or "").splitlines()
                )
            ),
        )
    except (OSError, ValueError, configparser.Error, csv.Error) as error:
        raise EnvironmentRefused("the metadata of a distribution cannot be read") from error


def _distribution(
    item: Distribution, root: Path, folder: Path
) -> tuple[dict[str, object], set[Path]]:
    """Return one distribution with its files, and every file its RECORD names."""
    metadata = _metadata(item)
    name = metadata.name
    if not metadata.rows:
        raise EnvironmentRefused(f"{name} has no RECORD")
    if metadata.editable:
        raise EnvironmentRefused(f"{name} is an editable installation")
    files, claimed = [], set()
    for path, recorded in metadata.rows:
        target = Path(os.path.normpath(folder / path))
        if not target.is_relative_to(root):
            raise EnvironmentRefused(f"{name} records a file outside the environment")
        claimed.add(target)
        if target.parent == root / "bin" and target.name in metadata.scripts:
            continue
        if _left_out(PurePosixPath(path)):
            continue
        digest = _sha256(target)
        if recorded != _recorded(digest):
            raise EnvironmentRefused(f"{name}: {path} is not the file that was installed")
        files.append({"path": path, "sha256": digest})
    described: dict[str, object] = {
        "kind": DISTRIBUTION_KIND,
        "name": name,
        "version": metadata.version,
        "files": sorted(files, key=lambda entry: entry["path"]),
    }
    return described, claimed


def _left_out(path: PurePosixPath) -> bool:
    """Return whether a file is a cache or a note of the installer."""
    if "__pycache__" in path.parts:
        return True
    noted = path.parts[0].endswith(".dist-info")
    return noted and "/".join(path.parts[1:]) not in _KEPT_METADATA


def _recorded(digest: str) -> str:
    """Return a SHA-256 as a RECORD writes it."""
    encoded = base64.urlsafe_b64encode(binascii.unhexlify(digest)).decode("ascii")
    return "sha256=" + encoded.rstrip("=")


def _files(folder: Path) -> Iterator[Path]:
    """Yield every file below a folder outside the byte-code caches."""
    for current, names, files in os.walk(folder, onerror=_unreadable):
        names[:] = sorted(name for name in names if name != "__pycache__")
        for name in names:
            if (Path(current) / name).is_symlink():
                raise EnvironmentRefused(f"{name} in the installation folder is a link")
        for name in files:
            yield Path(current) / name


def _unreadable(error: OSError) -> None:
    """Refuse a folder that cannot be listed, which a walk would leave out."""
    raise EnvironmentRefused("a folder of the installation cannot be read") from error


def _text(path: Path) -> str:
    """Return the text of a settings or path file."""
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise EnvironmentRefused(f"{path.name} is not UTF-8 text") from None


def _sha256(path: Path) -> str:
    """Return the SHA-256 of one regular file that is no link."""
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise EnvironmentRefused(f"{path.name} is not a regular file")
        with path.open("rb") as handle:
            return hashlib.file_digest(handle, "sha256").hexdigest()
    except FileNotFoundError:
        raise EnvironmentRefused(f"{path.name} is missing") from None
    except OSError as error:
        raise EnvironmentRefused(f"{path.name} cannot be read") from error


def _interpreter_facts(root: Path) -> tuple[str, str, str]:
    """Return what the interpreter says of itself, with no path file read."""
    python = (root / "bin" / "python").resolve()
    if not python.is_file():
        raise EnvironmentRefused("the environment has no interpreter")
    with open_trusted_executable(
        python,
        required_owner_uid=python.stat().st_uid,
        forbidden_mode_bits=stat.S_IWOTH,
        require_single_link=False,
    ) as executable:
        result = run_trusted_command(
            executable,
            ("-I", "-S", "-c", _FACTS),
            environment={"LC_ALL": "C.UTF-8", "PATH": ""},
            timeout_seconds=60,
            output_limit=4096,
        )
    facts = result.stdout.decode("utf-8", errors="replace").splitlines()
    if result.returncode != 0 or len(facts) != 3:
        raise EnvironmentRefused("the environment's interpreter does not say what it is")
    return facts[0], facts[1], facts[2]
