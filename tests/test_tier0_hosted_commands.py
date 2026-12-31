# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the reader of hosted jobs
"""Commit workflows, local actions, Make targets and scripts, and read what each job runs."""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_hosted_commands import hosted_jobs


def _jobs(root: Path, workflow: str, **files: str) -> tuple[str, ...]:
    """Return the jobs of a repository with one workflow; ``__`` in a name stands for ``/``."""
    named = {name.replace("__", "/").replace("_dot_", "."): text for name, text in files.items()}
    return hosted_jobs(
        release_view(root / "repository", {".github/workflows/ci.yml": workflow, **named})
    )


def _lines(job: str) -> list[str]:
    """Return the commands of a job without the empty lines, one space between two words."""
    return [" ".join(line.split()) for line in job.split("\n") if line.strip()]


def test_each_job_has_its_own_commands(tmp_path: Path) -> None:
    """A folder of a step, a job or a workflow is a ``cd``, and an action is one line.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    first, second = _jobs(
        tmp_path,
        """on: push
defaults:
  run:
    working-directory: whole
jobs:
  one:
    steps:
      - uses: owner/action@1
        with:
          build-args: >-
            --first
            --second
          flag: true
      - name: neither a command nor an action
      - run: |
          a \\
            --b
      - run: c  # a remark
        working-directory: own
  two:
    defaults:
      run:
        shell: bash
        working-directory: job
    steps:
      - uses: actions/checkout@1
      - run: d
  called:
    uses: ./.github/workflows/other.yml
""",
    )
    assert _lines(first) == [
        "uses: owner/action@1 build-args: --first --second flag: true",
        *("cd whole", "a --b", "cd own", "c"),
    ]
    assert _lines(second) == ["uses: actions/checkout@1", "cd job", "d"]


def test_what_cannot_end_a_job_is_left_out(tmp_path: Path) -> None:
    """A failure that is allowed, never happens or is thrown away shows nothing.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    jobs = _jobs(
        tmp_path,
        """on: push
jobs:
  soft:
    continue-on-error: true
    steps:
      - run: a
  never:
    if: ${{ false }}
    steps:
      - run: b
  hard:
    if: github.event_name == 'push'
    continue-on-error: ${{ matrix.new }}
    steps:
      - run: c
        continue-on-error: true
      - run: d
        if: false
      - run: |
          e || true
          f || :
          g || echo failed
          h \\
            || exit 0
          i || exit 1
          j || truth
      - run: k
        if: always()
""",
    )
    assert [_lines(job) for job in jobs] == [["i || exit 1", "j || truth", "k"]]


def test_a_local_action_gives_its_steps_once(tmp_path: Path) -> None:
    """Composite actions may use each other; an action of another kind has no steps.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    composite = "runs:\n  using: composite\n  steps:\n"
    (job,) = _jobs(
        tmp_path,
        """on: push
jobs:
  one:
    steps:
      - uses: ./.github/actions/first
      - uses: ./.github/actions/node
      - uses: ./.github/actions/absent
""",
        _dot_github__actions__first__action_dot_yml=(
            f"{composite}    - run: a\n    - uses: ./.github/actions/second\n"
        ),
        _dot_github__actions__second__action_dot_yaml=(
            f"{composite}    - run: b\n    - uses: ./.github/actions/first\n"
        ),
        _dot_github__actions__node__action_dot_yml="runs:\n  using: node24\n  main: a.js\n",
    )
    assert [line for line in _lines(job) if not line.startswith("uses:")] == ["a", "b"]


@pytest.mark.parametrize(
    "workflow", ["on: push\n", "jobs: [one]\n", "jobs:\n  one:\n    steps: none\n", "jobs: {\n"]
)
def test_a_workflow_of_another_shape_has_no_jobs(tmp_path: Path, workflow: str) -> None:
    """GitHub refuses such a file, so it runs nothing."""
    assert _jobs(tmp_path, workflow) == ()


def test_the_scripts_that_a_job_names_are_read(tmp_path: Path) -> None:
    """A path, a module, a Make target and a name inside the folder of a step start a script.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    step = "on: push\njobs:\n  one:\n    steps:\n      - run: |\n"
    commands = ("tools/one.sh", "make check", "cd ci/deep && ./here.sh", "tools/plain")
    (job,) = _jobs(
        tmp_path,
        step + "".join(f"          {command}\n" for command in commands),
        Makefile="check:\n\t@python -m tools.two\n",
        tools__one_dot_sh="first\ntools/three\n# tools/never.sh\n",
        tools__two_dot_py='"""Run tools/never.sh by hand."""\nrun(["second", "--now"])\n',
        tools__three="#!/bin/sh\nthird || true\nfourth\ntools/one.sh\n",
        ci__deep__here_dot_sh="fifth\n",
        tools__plain="sixth\n",
        tools__never_dot_sh="seventh\n",
        tools__one_dot_sh_dot_bak="eighth\n",
        src__one_dot_sh="ninth\n",
    )
    lines = _lines(job)
    found = [word for word in ("first", "second", "third", "fourth", "fifth") if word in lines]
    assert found == ["first", "fourth", "fifth"]
    assert 'run(["second --now"])' in lines
    assert lines.count("first") == 1
    assert not {"sixth", "seventh", "eighth", "ninth"} & set(lines)


def test_a_script_leads_on_to_make_and_to_other_scripts(tmp_path: Path) -> None:
    """Make behind a script, a script behind a recipe and an imported script are followed.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    (job,) = _jobs(
        tmp_path,
        "on: push\njobs:\n  one:\n    steps:\n      - run: make ci\n",
        Makefile=(
            "ci:\n\tpython tools/gate.py\nlisted:\n\tone\n\ttools/last.sh\n"
            "called:\n\ttwo || true\n\tthree\nnever:\n\tfour\n"
        ),
        tools__gate_dot_py="from table import CHECKS\nfrom tools import deep\nimport tools.deep.er\n",
        tools__table_dot_py='CHECKS = [("/usr/bin/make", "listed")]\n',
        tools__deep_dot_py='from . import beside\nrun(["make", "called"])\n',
        tools__deep__er_dot_py="five = 1\n",
        tools__beside_dot_py="six = 1\n",
        tools__last_dot_sh="python ci/broken.py\nmake ci\n",
        ci__broken_dot_py="import never\ndef (\n",
        ci__never_dot_py="seven = 1\n",
        never_dot_py="eight = 1\n",
    )
    lines = _lines(job)
    assert {"one", "three", "five = 1", "six = 1", "def ("} <= set(lines)
    assert not {"two", "two || true", "four", "seven = 1", "eight = 1"} & set(lines)
    assert lines.count("one") == lines.count("three") == 1


@pytest.mark.parametrize(
    ("command", "recipes"),
    [
        ("/usr/bin/make listed", True),
        ("/usr/local/bin/make listed", True),
        ("sudo /usr/bin/make listed", True),
        ("/usr/bin/cmake listed", False),
        ("/usr/bin/make/ listed", False),
        ("tools/make listed", False),
        ("/usr/bin/make -C other listed", False),
    ],
)
def test_make_may_be_called_by_its_path(tmp_path: Path, command: str, recipes: bool) -> None:
    """Only a program with the name of Make makes a target of the own Makefile."""
    (job,) = _jobs(
        tmp_path,
        f"on: push\njobs:\n  one:\n    steps:\n      - run: {command}\n",
        Makefile="listed:\n\tone\n",
    )
    assert ("one" in _lines(job)) is recipes
