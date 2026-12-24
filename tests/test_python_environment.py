# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the installed files of a tool
"""Read real virtual environments, and refuse those whose files do not say what runs."""

from __future__ import annotations

import hashlib
import json
import platform
import sys
import sysconfig
from collections.abc import Callable
from pathlib import Path

import pytest
from tool_environment_support import SCANNER_FILES, install, make_environment, recorded

from rigor_foundry.audit_primitives import canonical_digest
from rigor_foundry.python_environment import EnvironmentRefused, read_python_environment

INFO = "ordinantia-0.1.0.dist-info"


def _sha256(text: str) -> str:
    """Return the SHA-256 of a text's bytes."""
    return hashlib.sha256(text.encode()).hexdigest()


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """Return the installation folder of an environment with the scanner in it."""
    made = make_environment(tmp_path / "tool")
    install(made)
    return made


def test_an_environment_is_described_by_its_files(folder: Path, tmp_path: Path) -> None:
    """The wheel's files are listed, what the installer writes is left out."""
    install(folder, "Zeta_Lib", "2.0.0", {"zeta.py": "Z = 1\n"}, scripts=("Zeta",))
    environment = read_python_environment(tmp_path / "tool")
    found = environment.distribution("ordinantia")
    assert (found["kind"], found["version"]) == ("python-distribution", "0.1.0")
    assert found["files"] == [
        {"path": path, "sha256": hashlib.sha256((folder / path).read_bytes()).hexdigest()}
        for path in sorted(
            [
                *SCANNER_FILES,
                *(f"{INFO}/{name}" for name in ("METADATA", "WHEEL", "entry_points.txt")),
            ]
        )
    ]
    others = environment.distribution("zeta-lib")["files"]
    assert isinstance(others, list)
    assert "../../../bin/Zeta" not in [item["path"] for item in others]
    assert environment.member({"git": "a" * 64, "aide": "b" * 64}) == {
        "kind": "python-distribution",
        "implementation": sys.implementation.name,
        "python": platform.python_version(),
        "platform": sysconfig.get_platform(),
        "distributions": [
            {"name": "ordinantia", "version": "0.1.0", "sha256": canonical_digest(found)},
            {
                "name": "zeta-lib",
                "version": "2.0.0",
                "sha256": canonical_digest(environment.distribution("zeta-lib")),
            },
        ],
        "programs": [{"name": "aide", "sha256": "b" * 64}, {"name": "git", "sha256": "a" * 64}],
        "unlisted": [],
    }
    with pytest.raises(EnvironmentRefused, match="other is not installed"):
        environment.distribution("other")


def test_a_file_that_no_record_names_is_listed(folder: Path, tmp_path: Path) -> None:
    """A module or path file beside the packages is not silent; a cache is."""
    (folder / "extra.py").write_text("X = 1\n", encoding="utf-8")
    (folder / "ordinantia" / "added.pyc").write_bytes(b"code")
    started = "# note\n#/../../../../../..\n\nimport os\n../\n"
    (folder / "start.pth").write_text(started, encoding="utf-8")
    cache = folder / "ordinantia" / "__pycache__"
    cache.mkdir()
    (cache / "scanner.cpython-314.pyc").write_bytes(b"cached")
    assert read_python_environment(tmp_path / "tool").unlisted == (
        {"path": "extra.py", "sha256": _sha256("X = 1\n")},
        {"path": "ordinantia/added.pyc", "sha256": _sha256("code")},
        {"path": "start.pth", "sha256": _sha256(started)},
    )


def test_a_program_that_is_no_start_script_is_listed(folder: Path, tmp_path: Path) -> None:
    """A wheel can put files beside the folder; only named start scripts are left out."""
    record = folder / INFO / "RECORD"
    for name in ("bin/helper", "share/bin/ordinantia", "share/rules.txt", "share/ordinantia"):
        path = tmp_path / "tool" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("data\n", encoding="utf-8")
        with record.open("a", encoding="utf-8") as handle:
            handle.write(f"../../../{name},{recorded(b'data' + bytes([10]))},5\n")
    with record.open("a", encoding="utf-8") as handle:
        handle.write("ordinantia/__pycache__/scanner.cpython-314.pyc,,\n")
    files = read_python_environment(tmp_path / "tool").distribution("ordinantia")["files"]
    assert isinstance(files, list)
    assert [item["path"] for item in files if item["path"].startswith("..")] == [
        "../../../bin/helper",
        "../../../share/bin/ordinantia",
        "../../../share/ordinantia",
        "../../../share/rules.txt",
    ]


def _change(path: str, text: str) -> Callable[[Path], None]:
    """Return a change that writes one file of the installation folder."""

    def write(folder: Path) -> None:
        (folder / path).write_text(text, encoding="utf-8")

    return write


def _link(path: str) -> Callable[[Path], None]:
    """Return a change that puts a link in the place of a file or folder."""

    def link(folder: Path) -> None:
        moved = (folder / path).rename(folder.parent / "moved")
        (folder / path).symlink_to(moved)

    return link


def _record(row: str) -> Callable[[Path], None]:
    """Return a change that adds one row to the RECORD."""

    def add(folder: Path) -> None:
        with (folder / INFO / "RECORD").open("a", encoding="utf-8") as handle:
            handle.write(row + "\n")

    return add


def _elsewhere(folder: Path) -> None:
    """Keep the installation folder outside the environment, behind a link."""
    outside = folder.parents[3] / "elsewhere"
    folder.rename(outside)
    folder.symlink_to(outside)


def _settings(text: str) -> Callable[[Path], None]:
    """Return a change of the environment's settings."""
    return lambda folder: _change("../../../pyvenv.cfg", text)(folder)


def _second_folder(folder: Path) -> None:
    """Give the environment another folder for compiled packages."""
    root = folder.parents[2]
    (root / "lib64").unlink(missing_ok=True)
    (root / "lib64" / folder.parent.name / "site-packages").mkdir(parents=True)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_change("ordinantia/scanner.py", "RULES = 0\n"), "scanner.py is not the file that was"),
        (lambda folder: (folder / "ordinantia/scanner.py").unlink(), "scanner.py is missing"),
        (_link("ordinantia/scanner.py"), "scanner.py is not a regular file"),
        (_link("ordinantia"), "ordinantia in the installation folder is a link"),
        (lambda folder: (folder / INFO / "RECORD").unlink(), "ordinantia has no RECORD"),
        (
            lambda folder: install(
                folder, metadata={"direct_url.json": '{"dir_info": {"editable": true}}'}
            ),
            "ordinantia is an editable installation",
        ),
        (lambda folder: install(folder, version="0.2.0"), "ordinantia is installed twice"),
        (_change("away.pth", "../../../..\n"), "away.pth adds a folder outside"),
        (_change("away.pth", "imported/../../../../../..\n"), "away.pth adds a folder outside"),
        (_settings("include-system-site-packages = true\n"), "includes the system's packages"),
        (_settings("home = /usr/bin\n"), "includes the system's packages"),
        (lambda folder: (folder.parents[2] / "pyvenv.cfg").unlink(), "not a virtual environment"),
        (_second_folder, "has 2 installation folders, not one"),
        (_elsewhere, "installation folder lies outside the environment"),
        (_record("../../../../rules.txt,,"), "ordinantia records a file outside the environment"),
        (_record("/etc/hostname,,"), "ordinantia records a file outside the environment"),
        (_record("one field"), "metadata of a distribution cannot be read"),
        (_record("x" * 200_000 + ",,"), "metadata of a distribution cannot be read"),
        (_change(f"{INFO}/RECORD", ""), "ordinantia has no RECORD"),
        (_change(f"{INFO}/METADATA", "Name: a\nName: b\n"), "metadata of a distribution cannot"),
        (_change(f"{INFO}/entry_points.txt", "[console_scripts]\nx\n"), "metadata of a"),
        (_change(f"{INFO}/direct_url.json", "[]"), "metadata of a distribution cannot be read"),
        (_change(f"{INFO}/direct_url.json", '{"dir_info": 1}'), "metadata of a distribution"),
        (lambda folder: (folder / "left-1.0.dist-info").mkdir(), "metadata of a distribution"),
        (lambda folder: (folder / "bad.pth").write_bytes(b"\xff\n"), "bad.pth is not UTF-8 text"),
        (lambda folder: (folder.parents[2] / "bin/python").unlink(), "has no interpreter"),
    ],
)
def test_an_environment_that_does_not_say_what_runs_is_refused(
    folder: Path, tmp_path: Path, change: Callable[[Path], object], message: str
) -> None:
    """Changed files, links and code from elsewhere are refused, each by name."""
    change(folder)
    with pytest.raises(EnvironmentRefused, match=message):
        read_python_environment(tmp_path / "tool")


def test_an_installation_from_an_archive_is_accepted(folder: Path, tmp_path: Path) -> None:
    """The origin that an installer notes for a wheel file is no editable installation."""
    install(
        folder, metadata={"direct_url.json": json.dumps({"url": "file:///x", "archive_info": {}})}
    )
    assert read_python_environment(tmp_path / "tool").unlisted == ()


@pytest.mark.parametrize("program", ["echo a; echo b; echo c; exit 3", "echo 3.14"])
def test_an_interpreter_that_answers_otherwise_is_refused(folder: Path, program: str) -> None:
    """The version is what the interpreter says, never a guess."""
    python = folder.parents[2] / "bin" / "python"
    python.unlink()
    python.write_text(f"#!/bin/sh\n{program}\n", encoding="utf-8")
    python.chmod(0o755)
    with pytest.raises(EnvironmentRefused, match="interpreter does not say what it is"):
        read_python_environment(folder.parents[2])


@pytest.mark.parametrize(
    ("name", "message"),
    [
        ("ordinantia/scanner.py", "scanner.py cannot be read"),
        ("ordinantia/data", "a folder of the installation cannot be read"),
    ],
)
def test_what_cannot_be_read_is_not_left_out(folder: Path, name: str, message: str) -> None:
    """A file or folder without read permission ends the reading."""
    (folder / "ordinantia" / "data").mkdir()
    (folder / name).chmod(0)
    try:
        with pytest.raises(EnvironmentRefused, match=message):
            read_python_environment(folder.parents[2])
    finally:
        (folder / name).chmod(0o700)
