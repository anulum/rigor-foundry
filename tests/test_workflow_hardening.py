# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — CI runner egress hardening guard tests
"""Verify that every workflow job hardens its runner before any other step."""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.workflow_hardening import HARDEN_RUNNER_ACTION, hardening_errors

HARDEN = (
    "      - name: Harden the runner (egress audit)\n"
    f"        uses: {HARDEN_RUNNER_ACTION}\n"
    "        with:\n"
    "          egress-policy: audit\n"
)
GUARDED_HARDEN = (
    "      - name: Harden the runner (egress audit)\n"
    "        if: runner.os == 'Linux'\n"
    f"        uses: {HARDEN_RUNNER_ACTION}\n"
    "        with:\n"
    "          egress-policy: audit\n"
)
RUN = "      - run: echo ok\n"


def _workflow(root: Path, name: str, jobs: str) -> None:
    """Write one workflow with the given ``jobs`` block under ``root``."""
    path = root / ".github/workflows" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("on: push\npermissions: {}\njobs:\n" + jobs, encoding="utf-8")


def _job(name: str, runs_on: str, steps: str) -> str:
    """Return one job block that runs ``steps`` on ``runs_on``."""
    return f"  {name}:\n    runs-on: {runs_on}\n    steps:\n{steps}"


def test_committed_workflows_harden_every_job() -> None:
    """The repository's own workflows satisfy the guard."""
    assert hardening_errors() == []


@pytest.mark.parametrize(
    "runs_on",
    [
        "ubuntu-24.04",
        "windows-2025",
        "macos-15",
        "${{ matrix.runner }}",
        "self-hosted",
        "[self-hosted, linux]",
    ],
)
def test_every_runner_kind_passes_with_the_plain_first_step(tmp_path: Path, runs_on: str) -> None:
    """Linux, Windows, macOS, matrix and self-hosted jobs all take the same unguarded step."""
    _workflow(tmp_path, "ok.yml", _job("check", runs_on, HARDEN + RUN))
    assert hardening_errors(tmp_path) == []


def test_reusable_workflow_calls_run_no_steps_and_pass(tmp_path: Path) -> None:
    """A job that calls a reusable workflow has no steps of its own to harden."""
    _workflow(tmp_path, "ok.yml", "  reuse:\n    uses: ./.github/workflows/other.yml\n")
    assert hardening_errors(tmp_path) == []


@pytest.mark.parametrize(
    ("runs_on", "steps"),
    [
        ("ubuntu-24.04", RUN),
        ("ubuntu-24.04", RUN + HARDEN),
        ("ubuntu-24.04", GUARDED_HARDEN + RUN),
        ("windows-2025", RUN),
        ("macos-15", RUN),
        ("${{ matrix.runner }}", GUARDED_HARDEN + RUN),
    ],
)
def test_a_missing_late_or_guarded_first_step_is_reported(
    tmp_path: Path, runs_on: str, steps: str
) -> None:
    """A missing, late or Linux-only first step is one finding, on any runner."""
    _workflow(tmp_path, "ci.yml", _job("check", runs_on, steps))
    assert hardening_errors(tmp_path) == [
        ".github/workflows/ci.yml: job check must start by hardening the runner"
    ]


def test_empty_steps_are_reported(tmp_path: Path) -> None:
    """A job with an empty step list has no hardening step."""
    _workflow(tmp_path, "ci.yml", "  check:\n    runs-on: ubuntu-24.04\n    steps: []\n")
    assert hardening_errors(tmp_path) == [
        ".github/workflows/ci.yml: job check must start by hardening the runner"
    ]


def test_unreadable_and_jobless_workflows_are_reported(tmp_path: Path) -> None:
    """Malformed YAML and a workflow without a jobs mapping are refused, not skipped."""
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    (workflows / "bad.yml").write_text("jobs: [unclosed\n", encoding="utf-8")
    (workflows / "empty.yaml").write_text("on: push\njobs: []\n", encoding="utf-8")
    assert hardening_errors(tmp_path) == [
        ".github/workflows/bad.yml: workflow cannot be read for hardening",
        ".github/workflows/empty.yaml: workflow has no jobs mapping",
    ]
