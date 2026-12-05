# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the editor checks never inherit the outer repository's Git variables
"""Run the editor make targets as a commit hook does and read the environment they pass on.

A pathspec, ``-a`` or ``--git-dir`` commit exports ``GIT_INDEX_FILE``, and with
``--git-dir`` also ``GIT_DIR`` and ``GIT_WORK_TREE``, as absolute paths to the outer
repository. The editor tests create their own repositories with Git; inheriting those
variables made their Git rewrite the outer index during a commit, which left the commit
empty. The make targets must therefore start the editor commands without every variable
``git rev-parse --local-env-vars`` lists, and with the rest of the environment unchanged.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROBE = """\
import json, os, sys
print(json.dumps({"argv": sys.argv[1:], "environment": dict(os.environ)}))
"""


def _local_variables() -> list[str]:
    """Return the variables Git treats as local to one repository."""
    listed = subprocess.run(
        ["git", "rev-parse", "--local-env-vars"], capture_output=True, text=True, check=True
    )
    return listed.stdout.split()


def _run_target(target: str, tmp_path: Path) -> dict[str, object]:
    """Run ``make <target>`` with the outer Git variables set and npm replaced by a probe."""
    outer = tmp_path / "outer"
    subprocess.run(["git", "init", "-q", str(outer)], check=True)
    probe = tmp_path / "probe.py"
    probe.write_text(PROBE, encoding="utf-8")
    environment = dict(os.environ)
    environment.update(
        {
            "GIT_DIR": str(outer / ".git"),
            "GIT_WORK_TREE": str(outer),
            "GIT_INDEX_FILE": str(outer / ".git" / "next-index-1.lock"),
            "GIT_OBJECT_DIRECTORY": str(outer / ".git" / "objects"),
            "RIGOR_EDITOR_PROBE_MARKER": "kept",
        }
    )
    completed = subprocess.run(
        ["make", "-s", "-C", str(ROOT), target, f"NPM={sys.executable} {probe}"],
        capture_output=True,
        text=True,
        env=environment,
        check=True,
    )
    result: dict[str, object] = json.loads(completed.stdout.strip().splitlines()[-1])
    return result


@pytest.mark.skipif(shutil.which("make") is None, reason="the editor targets are make targets")
@pytest.mark.parametrize(
    ("target", "command"), [("editor-check", "check"), ("editor-coverage", "test:coverage")]
)
def test_the_editor_targets_drop_every_repository_local_git_variable(
    tmp_path: Path, target: str, command: str
) -> None:
    """No variable Git lists as repository-local reaches the editor command."""
    result = _run_target(target, tmp_path)
    environment = result["environment"]
    assert isinstance(environment, dict)
    assert result["argv"] == ["run", command, "--prefix", "editors/vscode"]
    leaked = sorted(name for name in _local_variables() if name in environment)
    assert leaked == []
    assert environment["RIGOR_EDITOR_PROBE_MARKER"] == "kept"
