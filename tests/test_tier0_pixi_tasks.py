# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the tasks that a workflow runs through Pixi
"""Follow what a workflow runs through the tasks of Pixi, in every form that a task can have."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_hosted_commands import hosted_jobs
from rigor_foundry.tier0_pixi_tasks import pixi_manifest, tasks_run_by

MANIFEST = """\
[tasks]
words = "python tools/a.py --now"
listed = { cmd = ["python", "tools/b.py", "a|b"], cwd = "web" }
lines = { cmd = "first\\nsecond \\\\\\n  third\\nfourth || true" }
one = { cmd = "last", depends-on = "words" }
all = { depends-on = ["one", { task = "listed", args = ["x"] }, 3] }
alias = [{ task = "words" }, "lines"]
empty = { cmd = "" }
ring = { cmd = "round", depends-on = ["ring"] }

[target.linux-64.tasks]
words = "python tools/linux.py"

[feature.checks.tasks]
featured = "featured --now"

[feature.checks.target.unix.tasks]
nested = "nested --now"
"""
WORDS = ["python tools/a.py --now", "python tools/linux.py"]


@pytest.mark.parametrize(
    ("commands", "lines"),
    [
        ("pixi run words", WORDS),
        ('"$RUNNER_TEMP/pixi" run --locked words', WORDS),
        ('"$pixi" run -e checks --frozen words --more', WORDS),
        ("pixi run --environment checks listed", ["cd web && python tools/b.py a?b"]),
        ("pixi run lines", ["first ; second  third"]),
        ("pixi run one", ["last", *WORDS]),
        ("pixi run all", ["last", "cd web && python tools/b.py a?b", *WORDS]),
        ("pixi run alias", [*WORDS, "first ; second  third"]),
        ("pixi run empty", []),
        ("pixi run ring && pixi run ring", ["round"]),
        ("pixi run featured; pixi run nested", ["featured --now", "nested --now"]),
        ("pixi run python tools/c.py", []),
        ("pixi run words || true", []),
        ("pixi run --manifest-path tools/pixi.toml words", []),
        ("words", []),
        ("echo pixi run words", []),
    ],
)
def test_a_call_runs_a_task_and_what_it_depends_on(commands: str, lines: list[str]) -> None:
    """A task is given once, in its folder; a command that is no task is not looked for."""
    found = tasks_run_by(commands, pixi_manifest(MANIFEST, ""))
    assert [line for line in found.split("\n") if line] == lines


def test_the_manifest_can_stand_in_the_project_file() -> None:
    """``pixi.toml`` comes first, and a file that is not well-formed holds no task."""
    project = '[tool.pixi.tasks]\nwords = "project"\n'
    assert tasks_run_by("pixi run words", pixi_manifest("", project)) == "project"
    assert tasks_run_by("pixi run words", pixi_manifest(MANIFEST, project)).split("\n") == WORDS
    for pixi, other in (("[tasks", project), ("", "[tool"), ("", ""), ("tasks = 3\n", "")):
        assert tasks_run_by("pixi run words", pixi_manifest(pixi, other)) == ""


def test_tables_inside_each_other_are_followed_to_the_last() -> None:
    """A manifest decides how deep its tables are; the order of the tasks stays that of it."""
    manifest: dict[str, object] = {"tasks": {"words": "deepest"}}
    for level in range(3 * sys.getrecursionlimit()):
        manifest = {("feature", "target")[level % 2]: {"inner": manifest}}
    manifest["tasks"] = {"words": "first"}
    assert tasks_run_by("pixi run words", manifest) == "first\ndeepest"


def test_a_task_leads_on_to_make_and_to_scripts(tmp_path: Path) -> None:
    """A hosted job holds the task, the recipe that it makes and the script that it starts.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    files = {
        "pixi.toml": '[tasks]\ncheck = "make lint"\ntest = "bash tools/all.sh"\n',
        "Makefile": "lint:\n\truff check src\n",
        "tools/all.sh": "pytest tests\n",
        ".github/workflows/ci.yml": "on: push\njobs:\n  one:\n    steps:\n"
        "      - run: pixi run --locked check\n      - run: pixi run --locked test\n",
    }
    (job,) = hosted_jobs(release_view(tmp_path / "repository", files))
    assert {"make lint", "ruff check src", "bash tools/all.sh", "pytest tests"} <= {
        line.strip() for line in job.split("\n")
    }
