# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the workflows without stored secrets
"""Put uses of a stored secret into copies of the real workflows and actions."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tools._repository import ROOT
from tools.check_action_pins import action_pin_errors
from tools.workflow_secrets import secret_errors

NEW = ".github/workflows/new.yml"
JOB = "on: push\njobs:\n  work:\n    runs-on: ubuntu-24.04\n"


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """Return a folder with a copy of the workflows and actions."""
    shutil.copytree(ROOT / ".github", tmp_path / ".github")
    return tmp_path


def test_the_project_reads_no_stored_secret(repository: Path) -> None:
    """Its workflows use the token of the job, which GitHub makes and ends itself."""
    assert "secrets.GITHUB_TOKEN" in (ROOT / ".github/workflows/docker.yml").read_text("utf-8")
    assert secret_errors() == []
    assert secret_errors(repository) == []


@pytest.mark.parametrize(
    ("text", "place"),
    [
        ("    env:\n      KEY: ${{ secrets.KEY }}\n", "jobs.work.env.KEY"),
        ("    env:\n      KEY: ${{ secrets.GITHUB_TOKEN_2 }}\n", "jobs.work.env.KEY"),
        ("    env:\n      KEY: a ${{ github.ref }} ${{ Secrets['KEY'] }}\n", "jobs.work.env.KEY"),
        ("    env:\n      ALL: |\n        ${{\n        toJSON(secrets) }}\n", "jobs.work.env.ALL"),
        ("    env:\n      KEY: ${{ format('}}{0}', secrets.KEY) }}\n", "jobs.work.env.KEY"),
        ("    if: secrets.KEY != ''\n", "jobs.work.if"),
        (
            "    steps:\n      - run: a\n      - run: b ${{ secrets.K }}\n",
            "jobs.work.steps[2].run",
        ),
        ("    secrets: inherit\n", "jobs.work.secrets"),
    ],
)
def test_each_use_of_a_stored_secret_is_named(repository: Path, text: str, place: str) -> None:
    """Every form in which a workflow can read a secret or hand it on is a finding."""
    (repository / NEW).write_text(JOB + text, encoding="utf-8")
    assert secret_errors(repository) == [f"{NEW}: {place} reads a stored secret"]


@pytest.mark.parametrize(
    "text",
    [
        "    env:\n      KEY: ${{ secrets.GITHUB_TOKEN }}\n",
        "    if: github.ref == 'refs/heads/main'\n",
        "    if: true\n",
        "    name: Look for secrets\n",
        "    # ${{ secrets.KEY }}\n",
    ],
)
def test_the_token_of_the_job_and_the_plain_word_pass(repository: Path, text: str) -> None:
    """A name, a comment and a condition without a secret are no use of one."""
    (repository / NEW).write_text(JOB + text, encoding="utf-8")
    assert secret_errors(repository) == []


def test_an_action_is_read_too(repository: Path) -> None:
    """A composite action in a folder of its own holds steps like a workflow."""
    action = repository / ".github/actions/new/action.yaml"
    action.parent.mkdir()
    action.write_text("runs:\n  steps:\n    - run: a ${{ secrets.KEY }}\n", encoding="utf-8")
    assert secret_errors(repository) == [
        ".github/actions/new/action.yaml: runs.steps[1].run reads a stored secret"
    ]


@pytest.mark.parametrize("payload", [b"jobs: {\n", b"\xff\xfe", b"on: push\non: push\n"])
def test_a_file_that_cannot_be_read_is_named(repository: Path, payload: bytes) -> None:
    """It is a finding and no clean result."""
    (repository / NEW).write_bytes(payload)
    assert secret_errors(repository) == [f"{NEW}: file cannot be read for its secrets"]


def test_the_workflow_guard_passes_the_findings_on(repository: Path) -> None:
    """The command that contributors and CI run names the use."""
    (repository / NEW).write_text(JOB + "    secrets: inherit\n", encoding="utf-8")
    assert f"{NEW}: jobs.work.secrets reads a stored secret" in action_pin_errors(repository)
