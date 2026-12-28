# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tests of the isolated repository policy scan
"""Start the policy scan with and without its isolation, with the installed scanner."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT

BWRAP = Path("/usr/bin/bwrap")
SCRIPT = ROOT / "tools/run_policy_scan.sh"
OFFLINE = (str(BWRAP), "--die-with-parent", "--new-session", "--unshare-net")


def _workspace(folder: Path, source: str) -> Path:
    """Make a folder with this repository's Semgrep rules and one source file."""
    root = folder / "workspace"
    (root / "src").mkdir(parents=True)
    (root / "tools").mkdir()
    shutil.copy(ROOT / ".semgrep.yml", root)
    (root / "src/module.py").write_text(source, encoding="utf-8")
    return root


def _scan(root: Path, *isolation: str) -> subprocess.CompletedProcess[str]:
    """Run the script with what the system service passes on and nothing else."""
    passed = {name: os.environ[name] for name in ("PATH", "LD_LIBRARY_PATH") if name in os.environ}
    return subprocess.run(
        [*isolation, "bash", str(SCRIPT)],
        cwd=root,
        env=passed,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )


def test_a_scan_with_a_network_is_refused(tmp_path: Path) -> None:
    """The host has more interfaces than lo, so nothing is scanned.

    Parameters
    ----------
    tmp_path : Path
        Folder of the workspace.
    """
    result = _scan(_workspace(tmp_path, "eval('1 + 1')\n"))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr.startswith("The policy scan has a network.")


def test_a_scan_of_a_writable_workspace_is_refused(tmp_path: Path) -> None:
    """Without a network, the workspace still has to be read-only.

    Parameters
    ----------
    tmp_path : Path
        Folder of the workspace.
    """
    root = _workspace(tmp_path, "eval('1 + 1')\n")
    result = _scan(root, *OFFLINE, "--bind", "/", "/", "--dev", "/dev")
    assert result.returncode == 2, result.stderr
    assert result.stderr.startswith("The policy scan can write to the workspace.")


@pytest.mark.parametrize(("source", "status"), [("value = 1\n", 0), ("eval('1 + 1')\n", 1)])
def test_an_isolated_scan_reports_what_the_rules_find(
    tmp_path: Path, source: str, status: int
) -> None:
    """With both isolations the scanner runs and its exit status comes back.

    Parameters
    ----------
    tmp_path : Path
        Folder of the workspace, and of the home that the scanner may write to.
    source : str
        Clean Python or a violation of a repository rule.
    status : int
        Exit status of the scanner: one for a finding.
    """
    root = _workspace(tmp_path, source)
    home = tmp_path / "home"
    home.mkdir()
    isolation = ("--ro-bind", "/", "/", "--dev", "/dev", "--bind", str(home), str(home))
    folders = ("--setenv", "HOME", str(home), "--setenv", "TMPDIR", str(home))
    result = _scan(root, *OFFLINE, *isolation, *folders)
    assert result.returncode == status, result.stdout + result.stderr
    assert ("rigor-foundry-no-eval" in result.stdout) is bool(status)
