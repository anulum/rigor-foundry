# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the recorded rights of the workflow jobs
"""Each test changes a copy of the real workflows and of their record."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tools._repository import ROOT
from tools.check_action_pins import action_pin_errors
from tools.workflow_rights import RECORD, rights_errors

_STALE = ".github/workflows/stale.yml"
_UNREADABLE = [f"{RECORD}: the record cannot be read"]


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    """Return a folder with a copy of the workflows and of the record."""
    shutil.copytree(ROOT / ".github/workflows", tmp_path / ".github/workflows")
    (tmp_path / "tools").mkdir()
    shutil.copy2(ROOT / RECORD, tmp_path / RECORD)
    return tmp_path


def _replace(path: Path, old: str, new: str) -> None:
    """Replace a text that stands once in a file."""
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1
    path.write_text(text.replace(old, new), encoding="utf-8")


def test_the_record_fits_the_workflows(repository: Path) -> None:
    """Every job of the project holds the recorded rights."""
    assert rights_errors() == []
    assert rights_errors(repository) == []


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("      issues: write\n", "      issues: write\n      packages: write\n"),
        ("      issues: write\n", "      issues: read\n"),
        ("      pull-requests: write\n", ""),
    ],
)
def test_a_job_with_other_rights_is_found(repository: Path, old: str, new: str) -> None:
    """One more, one less and a changed right all need a change of the record."""
    _replace(repository / _STALE, old, new)
    assert rights_errors(repository) == [
        f"{_STALE}: {RECORD} does not record the rights of job stale"
    ]


def test_a_job_gets_the_rights_of_its_workflow(repository: Path) -> None:
    """A job that states none holds those of the workflow, and all of them without any."""
    new = repository / ".github/workflows/new.yaml"
    job = "on: push\njobs:\n  work:\n    runs-on: ubuntu-24.04\n    steps: []\n"
    finding = f".github/workflows/new.yaml: {RECORD} does not record the rights of job work"
    for stated, expected in (
        ("", [finding]),
        ("permissions: read-all\n", [finding]),
        ("permissions:\n  contents: write\n", [finding]),
        ("permissions:\n  contents: read\n", []),
        ("permissions: {}\n", []),
    ):
        new.write_text(stated + job, encoding="utf-8")
        assert rights_errors(repository) == expected


def test_an_entry_that_no_job_needs_is_found(repository: Path) -> None:
    """An entry goes with its job, and when the job only reads the source."""
    finding = f"{RECORD}: stale.yml has no job stale that needs an entry"
    workflow = repository / _STALE
    _replace(workflow, "      issues: write\n      pull-requests: write\n", "")
    assert rights_errors(repository) == [finding]
    workflow.unlink()
    assert rights_errors(repository) == [finding]


@pytest.mark.parametrize(
    "text",
    [
        "jobs:\n  a: {}\n  a: {}\n",
        "on: push\n",
        "on: push\njobs: []\n",
        "on: push\njobs:\n  a: 1\n",
    ],
)
def test_a_workflow_that_cannot_be_read_is_named(repository: Path, text: str) -> None:
    """A workflow without readable jobs is a finding, and the others are still compared."""
    (repository / ".github/workflows/broken.yml").write_text(text, encoding="utf-8")
    assert rights_errors(repository) == [
        ".github/workflows/broken.yml: the rights of the jobs cannot be read"
    ]


@pytest.mark.parametrize(
    "entry",
    [
        'workflow = "stale.yml"\njob = "stale"\nreason = "Again."\nrights = {}\n',
        'workflow = "new.yml"\njob = "work"\nreason = " "\nrights = {}\n',
        'workflow = "new.yml"\njob = "work"\nrights = {}\n',
        "workflow = \n",
    ],
)
def test_a_record_that_leaves_something_open_is_refused(repository: Path, entry: str) -> None:
    """A second entry, one without a reason and broken TOML stop the comparison."""
    record = repository / RECORD
    record.write_text(record.read_text(encoding="utf-8") + "\n[[entry]]\n" + entry, "utf-8")
    assert rights_errors(repository) == _UNREADABLE


def test_the_workflow_guard_asks_for_the_record(repository: Path) -> None:
    """The guard of the workflows passes the findings on."""
    (repository / RECORD).unlink()
    assert rights_errors(repository) == _UNREADABLE
    assert _UNREADABLE[0] in action_pin_errors(repository)
