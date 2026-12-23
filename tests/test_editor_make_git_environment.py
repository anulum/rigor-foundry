# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the environment that the editor make targets pass on
"""Run the editor make targets as a commit hook does and read the environment they pass on.

A pathspec, ``-a`` or ``--git-dir`` commit exports ``GIT_INDEX_FILE``, and with
``--git-dir`` also ``GIT_DIR`` and ``GIT_WORK_TREE``, as absolute paths to the outer
repository. The editor tests create their own repositories with Git; inheriting those
variables made their Git rewrite the outer index during a commit, which left the commit
empty. The make targets must therefore start the editor commands without every variable
``git rev-parse --local-env-vars`` lists, and with the rest of the environment unchanged.

The editor tests also start ``rigor`` and ``python`` from ``PATH``. A push from a shell
outside the project environment ran an older installation there. The targets therefore
put the environment of ``$(PYTHON)`` first and refuse one without ``rigor``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROBE = """\
import json, os, shutil, sys
found = {name: shutil.which(name) for name in ("python", "rigor")}
print(json.dumps({"argv": sys.argv[1:], "environment": dict(os.environ), "found": found}))
"""
TARGETS = {"editor-check": "check", "editor-coverage": "test:coverage"}


def _local_variables() -> list[str]:
    """Return the variables Git treats as local to one repository."""
    listed = subprocess.run(
        ["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True, check=True
    )
    return listed.stdout.split()


def _program(path: Path) -> Path:
    """Write an executable that does nothing and return its path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _environment(root: Path) -> Path:
    """Create a Python environment without ``rigor`` and return its interpreter."""
    venv.create(root)
    return root / "bin" / "python"


def _run_target(
    target: str, tmp_path: Path, interpreter: Path
) -> subprocess.CompletedProcess[str]:
    """Run ``make <target>`` as a commit hook does, with a probe in the place of npm.

    Another ``rigor`` stands first on ``PATH``.
    """
    outer = tmp_path / "outer"
    subprocess.run(["git", "init", "-q", str(outer)], check=True)
    probe = tmp_path / "probe.py"
    probe.write_text(PROBE, encoding="utf-8")
    elsewhere = _program(tmp_path / "elsewhere" / "rigor").parent
    environment = dict(os.environ)
    environment.update(
        {
            "GIT_DIR": str(outer / ".git"),
            "GIT_WORK_TREE": str(outer),
            "GIT_INDEX_FILE": str(outer / ".git" / "next-index-1.lock"),
            "GIT_OBJECT_DIRECTORY": str(outer / ".git" / "objects"),
            "PATH": f"{elsewhere}:{environment['PATH']}",
            "RIGOR_EDITOR_PROBE_MARKER": "kept",
        }
    )
    return subprocess.run(
        [
            *("make", "-s", "-C", str(ROOT), target),
            *(f"PYTHON={interpreter}", f"NPM={sys.executable} {probe}"),
        ],
        capture_output=True,
        text=True,
        env=environment,
        check=False,
    )


@pytest.mark.parametrize(("target", "command"), TARGETS.items())
def test_the_editor_targets_drop_every_repository_local_git_variable(
    tmp_path: Path, target: str, command: str
) -> None:
    """No variable Git lists as repository-local reaches the editor command."""
    interpreter = _environment(tmp_path / "environment")
    _program(interpreter.with_name("rigor"))
    completed = _run_target(target, tmp_path, interpreter)
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["argv"] == ["run", command, "--prefix", "editors/vscode"]
    leaked = sorted(name for name in _local_variables() if name in result["environment"])
    assert leaked == []
    assert result["environment"]["RIGOR_EDITOR_PROBE_MARKER"] == "kept"


@pytest.mark.parametrize("target", TARGETS)
def test_the_editor_targets_use_the_programs_of_their_python(tmp_path: Path, target: str) -> None:
    """Another ``rigor`` earlier on ``PATH`` is not the one that the editor tests start."""
    interpreter = _environment(tmp_path / "environment")
    rigor = _program(interpreter.with_name("rigor"))
    completed = _run_target(target, tmp_path, interpreter)
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout)["found"] == {
        "python": str(interpreter),
        "rigor": str(rigor),
    }


@pytest.mark.parametrize("target", TARGETS)
def test_the_editor_targets_refuse_an_environment_without_rigor(
    tmp_path: Path, target: str
) -> None:
    """The one elsewhere on ``PATH`` must not take its place."""
    interpreter = _environment(tmp_path / "environment")
    completed = _run_target(target, tmp_path, interpreter)
    assert (completed.returncode, completed.stdout) == (2, "")
    assert f"No rigor beside {interpreter}; run 'make install' first." in completed.stderr


@pytest.mark.parametrize("target", TARGETS)
def test_the_editor_targets_stop_without_an_interpreter(tmp_path: Path, target: str) -> None:
    """A path that does not exist ends the target before npm starts."""
    completed = _run_target(target, tmp_path, tmp_path / "absent" / "python")
    assert (completed.returncode, completed.stdout) == (2, "")
    assert "absent/python" in completed.stderr
    assert "No rigor beside" not in completed.stderr
