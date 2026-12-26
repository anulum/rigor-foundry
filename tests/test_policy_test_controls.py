# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the policy's controls that run tests
"""Run the test controls of the repository's own policy as its sandbox would."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Final

import pytest
from hang_guard import HANG_GUARD_SECONDS

_ROOT: Final = Path(__file__).resolve().parents[1]
_POLICY: Final = json.loads((_ROOT / "rigor-foundry-policy.json").read_text(encoding="utf-8"))
_CONTROLS: Final[dict[str, list[str]]] = {
    control["name"]: control["command"]
    for control in _POLICY["native_audits"]
    if "pytest" in control["command"]
}


def test_the_policy_has_controls_that_run_tests() -> None:
    """The cases below cannot all disappear without a word."""
    assert len(_CONTROLS) >= 6


def test_the_limit_of_every_control_ends_a_hang_and_not_a_slow_machine() -> None:
    """A control that needs 28 seconds alone needed more than 180 beside other work."""
    limits = {control["name"]: control["timeout_seconds"] for control in _POLICY["native_audits"]}
    assert limits == dict.fromkeys(limits, HANG_GUARD_SECONDS)


@pytest.mark.parametrize("name", _CONTROLS)
def test_a_control_passes_in_a_checkout_that_it_cannot_write(tmp_path: Path, name: str) -> None:
    """The sandbox mounts the repository read-only, and every warning fails a test run.

    Parameters
    ----------
    tmp_path : Path
        Holds a checkout with the repository's settings and one test that passes.
    name : str
        The control.
    """
    command = [sys.executable if part == "{python}" else part for part in _CONTROLS[name]]
    checkout = tmp_path / "checkout"
    test = checkout / command[-1]
    test.parent.mkdir(parents=True)
    test.write_text("def test_nothing():\n    pass\n", encoding="utf-8")
    shutil.copy(_ROOT / "pyproject.toml", checkout)
    checkout.chmod(0o555)
    try:
        result = subprocess.run(
            command,
            cwd=checkout,
            env=os.environ | {"PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
            timeout=HANG_GUARD_SECONDS,
        )
    finally:
        checkout.chmod(0o755)
    assert (result.returncode, result.stderr) == (0, ""), result.stdout
    assert "1 passed" in result.stdout
