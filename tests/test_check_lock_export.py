# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the check of the exported lock
"""Compare small exports, and the repository's own, with the locks behind them."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.check_lock_export import SOURCES, main

_KNOWN, _OTHER = "a" * 64, "b" * 64
_LOCK = f"""PyYAML==6.0.5 \\
    --hash=sha256:{_KNOWN} \\
    --hash=sha256:{"c" * 64}
    # via -r requirements/runtime.in
"""


def _package(name: str, version: str, digest: str = _KNOWN, marker: str = "") -> str:
    """Return one package of an export, as uv writes it."""
    condition = f'marker = "{marker}"\n' if marker else ""
    wheel = f'{{ url = "https://example.org/a.whl", hashes = {{ sha256 = "{digest}" }} }}'
    return f'[[packages]]\nname = "{name}"\nversion = "{version}"\n{condition}wheels = [{wheel}]\n'


_YAML = _package("pyyaml", "6.0.5")


def _project(root: Path, export: str) -> Path:
    """Write an export and four locks, of which one holds a package."""
    (root / "requirements").mkdir()
    for source in SOURCES:
        text = _LOCK if source == "runtime" else "# No package\n"
        (root / f"requirements/{source}.txt").write_text(text, encoding="utf-8")
    (root / "pylock.toml").write_text(f'lock-version = "1.0"\n{export}', encoding="utf-8")
    return root


@pytest.mark.parametrize(
    ("export", "messages"),
    [
        (_YAML, []),
        (_YAML + _package("pywin32", "1", marker="sys_platform == 'win32'"), []),
        (
            _YAML + _package("uvloop", "1", marker="sys_platform != 'win32'"),
            ["no lock holds uvloop"],
        ),
        (_YAML + _package("pywin32", "1"), ["no lock holds pywin32"]),
        (_package("pyyaml", "6.0.6"), ["it has pyyaml==6.0.6, but the locks have 6.0.5"]),
        (
            _package("pyyaml", "6.0.5", _OTHER),
            ["it names a wheel of pyyaml that no lock names"],
        ),
        (
            '[[packages]]\nname = "pyyaml"\nversion = "6.0.5"\n',
            ["it names no wheel of pyyaml"],
        ),
        ("packages = []\n", ["it lacks pyyaml"]),
    ],
    ids=["equal", "windows", "linux", "every-system", "version", "wheel", "no-wheel", "lacks"],
)
def test_an_export_that_was_not_made_again_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], export: str, messages: list[str]
) -> None:
    """Each package that the export and the locks see differently is one message.

    Parameters
    ----------
    tmp_path : Path
        The project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    export : str
        The packages of the export.
    messages : list[str]
        What the check must report, nothing when it passes.
    """
    assert main(_project(tmp_path, export)) == (1 if messages else 0)
    assert capsys.readouterr().err.splitlines() == [
        f"pylock.toml: {message}; run make lock-export" for message in messages
    ]


@pytest.mark.parametrize("export", ["packages = [", "[[packages]]\nversion = '1'\n", ""])
def test_an_export_that_cannot_be_read_does_not_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], export: str
) -> None:
    """Text that is no TOML, a package without its name and a file without packages stop it.

    Parameters
    ----------
    tmp_path : Path
        The project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    export : str
        The text after the version of the format.
    """
    assert main(_project(tmp_path, export)) == 2
    assert capsys.readouterr().err.startswith("pylock.toml: cannot be compared: ")


def test_the_export_is_made_from_the_locks_that_it_is_compared_with() -> None:
    """The recipe names the same four locks, and ``make lock`` ends with it."""
    recipes = (ROOT / "Makefile").read_text(encoding="utf-8")
    export = recipes.partition("\nlock-export:\n")[2].partition("\n\n")[0]
    assert tuple(re.findall(r"--constraint requirements/(\S+)\.txt", export)) == SOURCES
    assert recipes.partition("\nlock:\n")[2].partition("\n\n")[0].endswith("$(MAKE) lock-export")


def test_the_export_of_the_repository_fits_its_locks() -> None:
    """The command of the workflow reports its status."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_lock_export"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert (completed.returncode, completed.stderr) == (0, "")
