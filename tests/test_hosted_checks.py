# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — hosted static checks in the local preflight, tests
"""Hold the local preflight to the commands of the hosted quality job."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml
from hang_guard import HANG_GUARD_SECONDS

from tools._repository import ROOT
from tools.ci_workflows import CI_WORKFLOWS
from tools.hosted_checks import (
    ACTIONS_NOT_RUN,
    MODULES_NOT_RUN,
    RUN_BEFORE_A_PUSH,
    STEPS_NOT_RUN,
    STEPS_WITHOUT_THEIR_BASE,
    hosted_checks,
)
from tools.preflight import preflight_commands

QUALITY = CI_WORKFLOWS["quality"]


def _repository(root: Path, *steps: dict[str, object]) -> Path:
    """Write a repository whose quality job has the given steps."""
    workflow = root / QUALITY
    workflow.parent.mkdir(parents=True)
    document = {"name": "Quality", "on": "push", "jobs": {"quality": {"steps": list(steps)}}}
    workflow.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return root


def test_every_static_check_of_the_hosted_job_is_in_the_preflight() -> None:
    """Each checker that the workflow names runs, in both forms of the preflight."""
    text = (ROOT / QUALITY).read_text(encoding="utf-8")
    named = set(re.findall(r"^ *(?:- run: |run: )?python -m (tools\.check_\w+)", text, re.M))
    assert {"tools.check_ci_workflows", "tools.check_text_formats"} < named
    checks = hosted_checks()
    assert {arguments[0] for arguments in checks} >= named | {"bandit", "mypy", "reuse", "ruff"}
    for fast in (False, True):
        run = [step.argv[2:] for step in preflight_commands(fast=fast)]
        assert [arguments for arguments in run if arguments in checks] == list(checks)


def test_every_decision_names_something_of_the_hosted_job() -> None:
    """A decision about a step that is gone would hide a later step of that name."""
    text = (ROOT / QUALITY).read_text(encoding="utf-8")
    steps = yaml.safe_load(text)["jobs"]["quality"]["steps"]
    assert {str(step.get("uses", "")).partition("@")[0] for step in steps} >= set(ACTIONS_NOT_RUN)
    names = {step.get("name"): step for step in steps}
    assert set(names) >= set(STEPS_NOT_RUN) | set(STEPS_WITHOUT_THEIR_BASE)
    for name, (module,) in STEPS_WITHOUT_THEIR_BASE.items():
        fetch, command = names[name]["run"].splitlines()
        assert fetch.startswith('git fetch --no-tags --depth=1 origin "$BASE"')
        assert command == f'python -m {module} --base "$BASE"'
    for module in RUN_BEFORE_A_PUSH | set(MODULES_NOT_RUN):
        assert re.search(rf"python -m {re.escape(module)}(?: |$)", text, re.M), module


def test_a_pattern_becomes_the_files_that_a_shell_would_pass(tmp_path: Path) -> None:
    """The names, their order and every other argument are those of the shell."""
    line = "python -m ruff check --config 'lint.ignore=[]' src/a_*.py tests/*_a.py one.py"
    root = _repository(tmp_path, {"name": "Lint", "run": f"set -euo pipefail\n\n{line}\n"})
    sources = [f"src/a_{number}.py" for number in (7, 2, 11, 5, 9, 1, 12, 3, 8, 4, 10, 6)]
    for name in (*sources, "src/a_B.py", "src/b_1.py", "tests/x_a.py"):
        (root / name).parent.mkdir(exist_ok=True)
        (root / name).touch()
    shell = subprocess.run(
        ["/bin/sh", "-c", line.replace("python -m", "printf '%s\\n'", 1)],
        cwd=root,
        env={"LC_ALL": "C"},
        capture_output=True,
        text=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert hosted_checks(root) == (tuple(shell.stdout.splitlines()),)
    assert "src/a_10.py" in shell.stdout and "src/b_1.py" not in shell.stdout


def test_a_command_goes_on_after_a_line_break(tmp_path: Path) -> None:
    """A backslash at the end of a line joins the next line, as in the shell."""
    script = "python -m mypy \\\n  --strict src\npython -m reuse lint\n"
    root = _repository(tmp_path, {"name": "Types", "run": script, "shell": "bash"})
    assert hosted_checks(root) == (("mypy", "--strict", "src"), ("reuse", "lint"))


def test_what_is_decided_against_does_not_run(tmp_path: Path) -> None:
    """An excluded action, step or module leaves the other commands of the job."""
    root = _repository(
        tmp_path,
        {"uses": "actions/checkout@0123", "with": {"fetch-depth": 0}},
        {"name": "Keep the report", "uses": "actions/upload-artifact@0123"},
        {"name": "Install native audit sandbox", "run": "sudo apt-get install bubblewrap"},
        {
            "name": "Contracts",
            "run": "python -m pytest tests\npython -m rigor_foundry scan --root .\n"
            "python -m rigor_foundry residuals-check --root .\n",
        },
    )
    assert hosted_checks(root) == (("rigor_foundry", "residuals-check", "--root", "."),)


def test_a_step_that_fetches_its_base_runs_without_it(tmp_path: Path) -> None:
    """The shell and the network stay in the hosted run, the check itself runs here."""
    name, command = next(iter(STEPS_WITHOUT_THEIR_BASE.items()))
    script = f'git fetch origin "$BASE"\npython -m {command[0]} --base "$BASE"\n'
    root = _repository(
        tmp_path,
        {"name": name, "env": {"BASE": "0123"}, "run": script},
        {"name": "Licences", "run": "python -m reuse lint"},
    )
    assert hosted_checks(root) == (command, ("reuse", "lint"))


@pytest.mark.parametrize(
    ("step", "message"),
    [
        ({"uses": "someone/linter@0123"}, "someone/linter: no decision whether this step"),
        ({"name": "New", "uses": "someone/linter@0123"}, "New: no decision whether this step"),
        ({"name": "New", "run": "python -m pylint src"}, "New: no decision whether pylint runs"),
        (
            {"name": "New", "run": "python -m tools.fetch_schema"},
            "New: no decision whether tools.fetch_schema runs",
        ),
        (
            {"name": "New", "run": "python -m rigor_foundry doctor"},
            "New: no decision whether rigor_foundry doctor runs",
        ),
        (
            {"name": "New", "run": "python -m tools.audit", "env": {"STRICT": "1"}},
            "New: no decision whether this step",
        ),
        (
            {"name": "New", "run": "python -m tools.audit", "working-directory": "src"},
            "New: no decision whether this step",
        ),
        (
            {"name": "New", "run": "python tools/audit.py --strict"},
            "New: cannot run without a shell",
        ),
        ({"name": "New", "run": "python -m"}, "New: cannot run without a shell"),
        ({"name": "New", "run": "make lint"}, "New: cannot run without a shell"),
        ({"name": "New", "run": "python -m ruff check nowhere/*.py"}, "New: no file matches"),
    ],
)
def test_a_command_without_a_decision_is_refused(
    tmp_path: Path, step: dict[str, object], message: str
) -> None:
    """Whoever adds a hosted check has to say whether it runs before a push."""
    root = _repository(tmp_path, step)
    with pytest.raises(ValueError, match=re.escape(message)):
        hosted_checks(root)


@pytest.mark.parametrize(
    "tail", ["$ROOT", "`pwd`", "; true", "| tee log", "& true", "< in", "> out", "(a)"]
)
def test_a_command_that_needs_a_shell_is_refused(tmp_path: Path, tail: str) -> None:
    """Without a shell the text would reach the checker as an argument."""
    root = _repository(tmp_path, {"name": "New", "run": f"python -m reuse lint {tail}"})
    with pytest.raises(ValueError, match=r"^New: cannot run without a shell: python -m reuse"):
        hosted_checks(root)
