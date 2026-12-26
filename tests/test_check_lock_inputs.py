# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the dependency locks against their inputs
"""Compare small sets of locks, and the repository's own, with their input files."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tools._repository import ROOT
from tools.check_lock_inputs import TYPE_CHECK_LOCKS, main

HASH = "    --hash=sha256:" + "0" * 64
# The forms that pip-compile and uv write: one origin on the line of "via", several below it,
# a marker, a package that nobody asked for, and a version that an override sets.
FILES = {
    "requirements/runtime.in": "# Inputs\n\nPyYAML==6.0.5\n",
    "requirements/runtime.txt": f"""#
#    pip-compile --generate-hashes --output-file=requirements/runtime.txt requirements/runtime.in
#
pyyaml==6.0.5 \\
{HASH}
    # via -r requirements/runtime.in
""",
    "requirements/test.in": (
        '-r runtime.in\nbackports._tarfile==1.2.0; python_version < "3.12"\n'
        "pytest==9.2.0  # runner\n"
    ),
    "requirements/test-overrides.in": "pluggy==1.6.0\n",
    "requirements/ci.in": "pytest==9.2.0\nruff==0.17.7\n",
    "requirements/ci.txt": f"""#
#    pip-compile --generate-hashes --output-file=requirements/ci.txt requirements/ci.in
#
pluggy==1.6.0 \\
{HASH}
    # via pytest
pytest==9.2.0 \\
{HASH}
    # via -r requirements/ci.in
ruff==0.17.7 \\
{HASH}
    # via -r requirements/ci.in
""",
    "requirements/provenance.in": "backports.tarfile==1.2.0\nPyYAML==6.0.5\n",
    "requirements/provenance.txt": f"""#
#    pip-compile --generate-hashes --output-file=requirements/provenance.txt
#
backports-tarfile==1.2.0 \\
{HASH}
    # via -r requirements/provenance.in
pyyaml==6.0.5 \\
{HASH}
    # via -r requirements/provenance.in
""",
    "requirements/native.in": "tree-sitter==0.27.0\n",
    "requirements/native.txt": f"""#
#    pip-compile --generate-hashes --output-file=requirements/native.txt
#
tree-sitter==0.27.0 \\
{HASH}
    # via -r requirements/native.in
""",
    "requirements/test.txt": f"""#
#    pip-compile --constraint=requirements/runtime.txt --override requirements/test-overrides.in
#
backports-tarfile==1.2.0 ; python_version < "3.12" \\
{HASH}
    # via -r requirements/test.in
pluggy==1.6.0 \\
{HASH}
    # via
    #   --override requirements/test-overrides.in
    #   pytest
pytest==9.2.0 \\
{HASH}
    # via -r requirements/test.in
pyyaml==6.0.5 \\
{HASH}
    # via
    #   -c requirements/runtime.txt
    #   -r requirements/runtime.in
""",
}


def _project(root: Path, changes: dict[str, tuple[str, str]]) -> Path:
    """Write the locks and their inputs, with one replaced text in some of them.

    Parameters
    ----------
    root : Path
        The folder that receives the files.
    changes : dict[str, tuple[str, str]]
        The old and the new text, by path.

    Returns
    -------
    Path
        The project directory.
    """
    (root / "requirements").mkdir()
    for path, text in FILES.items():
        old, new = changes.get(path, ("", ""))
        assert old in text
        (root / path).write_text(text.replace(old, new, 1), encoding="utf-8")
    return root


def test_the_locks_of_the_repository_fit_their_inputs(capsys: pytest.CaptureFixture[str]) -> None:
    """Every committed lock holds what its input files ask for.

    Parameters
    ----------
    capsys : pytest.CaptureFixture[str]
        The check's output.
    """
    assert main() == 0
    assert capsys.readouterr().out == "Every dependency lock fits its input files\n"


@pytest.mark.parametrize("path", [".github/workflows/ci-quality.yml", "Makefile"])
def test_the_type_check_has_exactly_the_locks_that_the_check_reads(path: str) -> None:
    """The hosted job and ``make install`` give both type checkers the same packages.

    Parameters
    ----------
    path : str
        The file whose command installs them.
    """
    lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
    installed = [
        re.findall(r"-r (\S+)", line) for line in lines if "requirements/ci.txt -r" in line
    ]
    assert installed == [list(TYPE_CHECK_LOCKS)]


@pytest.mark.parametrize(
    ("path", "old", "new", "messages"),
    [
        ("test.in", "", "", []),
        ("runtime.txt", "pyyaml==", "PyYAML==", []),
        ("test.txt", "pytest==", "# No option: --constraint=requirements/none.txt\npytest==", []),
        (
            "test.in",
            "pytest==",
            "ruff==0.17.7\npytest==",
            ["test.txt: requirements/test.in asks for ruff==0.17.7; make the lock again"],
        ),
        (
            "test.in",
            "pytest==9.2.0",
            "pytest==9.2.1",
            ["test.txt: requirements/test.in asks for pytest==9.2.1; make the lock again"],
        ),
        (
            "test.in",
            "pytest==",
            "Pluggy==1.6.0\npytest==",
            ["test.txt: requirements/test.in asks for pluggy==1.6.0; make the lock again"],
        ),
        (
            "test.in",
            "pytest==9.2.0",
            "",
            ["test.txt: requirements/test.in does not ask for pytest; make the lock again"],
        ),
        (
            "runtime.in",
            "PyYAML==6.0.5",
            "PyYAML==6.0.6",
            [
                "runtime.txt: requirements/runtime.in asks for pyyaml==6.0.6; make the lock again",
                "test.txt: requirements/runtime.in asks for pyyaml==6.0.6; make the lock again",
            ],
        ),
        (
            "test-overrides.in",
            "1.6.0",
            "1.6.1",
            [
                "test.txt: requirements/test-overrides.in asks for pluggy==1.6.1; "
                "make the lock again"
            ],
        ),
        (
            "test.txt",
            "--override requirements/test-overrides.in\n#\n",
            "\n#\n",
            [
                "test.txt: requirements/test-overrides.in does not ask for pluggy; "
                "make the lock again",
                "test-overrides.in: no lock is made from it",
            ],
        ),
    ],
    ids=[
        "equal",
        "name-as-the-project-writes-it",
        "option-below-the-first-package",
        "new",
        "version",
        "only-indirect",
        "removed",
        "included-input",
        "override",
        "input-without-lock",
    ],
)
def test_a_lock_that_was_not_made_again_is_named(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    path: str,
    old: str,
    new: str,
    messages: list[str],
) -> None:
    """Each package that an input and its lock see differently is one message.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    path : str
        The changed file.
    old : str
        The replaced text.
    new : str
        The text in its place.
    messages : list[str]
        What the check must report, nothing when it passes.
    """
    root = _project(tmp_path, {f"requirements/{path}": (old, new)})
    assert main(root) == (1 if messages else 0)
    assert capsys.readouterr().err.splitlines() == [
        f"lock inputs: requirements/{message}" for message in messages
    ]


def test_a_package_of_the_tests_that_the_type_check_lacks_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every lock can fit its inputs while the job that type-checks the tests lacks a package.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    """
    pinned = "syrupy==7.0.4"
    root = _project(
        tmp_path,
        {
            "requirements/test.in": ("pytest==", f"{pinned}\npytest=="),
            "requirements/test.txt": (
                "pytest==",
                f"{pinned} \\\n{HASH}\n    # via -r requirements/test.in\npytest==",
            ),
        },
    )
    assert main(root) == 1
    assert capsys.readouterr().err == (
        "lock inputs: requirements/test.in: the job that type-checks the tests does not "
        "install syrupy; add it to requirements/ci.in\n"
    )


def test_an_input_counts_as_used_by_the_lock_that_includes_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An input without packages of its own and one without a lock of its own are both in use.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    """
    folder = _project(tmp_path, {}) / "requirements"
    (folder / "shared.in").write_text("tomli==2.4.0\n", encoding="utf-8")
    (folder / "all.in").write_text("-r runtime.in\n-r shared.in\n", encoding="utf-8")
    (folder / "all.txt").write_text(
        FILES["requirements/runtime.txt"]
        + f"tomli==2.4.0 \\\n{HASH}\n    # via -r requirements/shared.in\n",
        encoding="utf-8",
    )
    assert main(tmp_path) == 0
    assert capsys.readouterr().err == ""


def test_a_version_that_differs_from_a_constraint_is_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A package that only the dependencies need keeps the version of the constraining lock.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    """
    further = f"pluggy==1.5.0 \\\n{HASH}\n    # via pyyaml\npyyaml==6.0.5"
    root = _project(tmp_path, {"requirements/runtime.txt": ("pyyaml==6.0.5", further)})
    assert main(root) == 1
    assert capsys.readouterr().err == (
        "lock inputs: requirements/test.txt: pluggy==1.6.0, "
        "but requirements/runtime.txt has 1.5.0\n"
    )


@pytest.mark.parametrize(
    "line", ["pytest>=9", "pytest", "https://example.org/a.whl#sha256=0", "-e ."]
)
def test_an_input_without_an_exact_version_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], line: str
) -> None:
    """The check cannot compare what an input leaves open.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    line : str
        The line of the input file.
    """
    root = _project(tmp_path, {"requirements/test.in": ("pytest==9.2.0", line)})
    assert main(root) == 2
    assert capsys.readouterr().err == (
        f"lock inputs: requirements/test.in: needs an exact version: {line}\n"
    )


def test_a_lock_without_its_input_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without the input nothing shows what the lock should hold.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    capsys : pytest.CaptureFixture[str]
        The check's output.
    """
    root = _project(tmp_path, {})
    (root / "requirements/test.in").unlink()
    assert main(root) == 2
    assert "requirements/test.in" in capsys.readouterr().err


def test_the_module_runs_as_a_program() -> None:
    """The command of the workflow and of the commit hook reports its status."""
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_lock_inputs"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert (completed.returncode, completed.stderr) == (0, "")


def test_the_program_fails_when_a_lock_was_not_made_again(tmp_path: Path) -> None:
    """The same command in a project with an outdated lock ends with the status 1.

    Parameters
    ----------
    tmp_path : Path
        Owned project directory.
    """
    root = _project(tmp_path, {"requirements/test.in": ("pytest==9.2.0", "pytest==9.2.1")})
    (root / "tools").mkdir()
    for name in ("__init__.py", "_repository.py", "command_limit.py", "check_lock_inputs.py"):
        shutil.copyfile(ROOT / "tools" / name, root / "tools" / name)
    completed = subprocess.run(
        [sys.executable, "-m", "tools.check_lock_inputs"],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert completed.returncode == 1
    assert "asks for pytest==9.2.1; make the lock again" in completed.stderr
