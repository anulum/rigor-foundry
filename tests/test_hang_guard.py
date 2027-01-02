# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests wait for what they start with one shared limit
"""A number of seconds beside a started program makes it depend on how busy the host is."""

import ast
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from rigor_foundry.audit_primitives import DEFAULT_COMMAND_TIMEOUT_SECONDS
from tools import (
    check_consumer_outputs,
    check_project_memory_privacy,
    command_limit,
)
from tools._repository import ROOT
from tools.ci_workflows import read_workflow

_STARTS = frozenset({"run", "call", "check_call", "check_output"})
_WAITS = frozenset({"wait", "communicate", "join", "result"})


def numeric_limits(source: str) -> list[str]:
    """Return the calls that wait for a child, thread or event with a number of seconds.

    Parameters
    ----------
    source : str
        The Python source of one file.

    Returns
    -------
    list[str]
        The line and the called name of each such call.
    """
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        limits = [keyword.value for keyword in node.keywords if keyword.arg == "timeout"]
        if node.func.attr in _WAITS:
            limits += node.args[:1]
        elif node.func.attr not in _STARTS or ast.unparse(node.func.value) != "subprocess":
            continue
        if any(
            isinstance(limit, ast.Constant) and type(limit.value) in (int, float)
            for limit in limits
        ):
            found.append(f"{node.lineno} {ast.unparse(node.func)}")
    return found


@pytest.mark.parametrize(
    ("call", "found"),
    [
        ("subprocess.run(command, timeout=10)", ["1 subprocess.run"]),
        ("subprocess.check_output(command, timeout=2.5)", ["1 subprocess.check_output"]),
        ("child.communicate(timeout=60)", ["1 child.communicate"]),
        ("worker.join(5)", ["1 worker.join"]),
        ("subprocess.run(command, timeout=HANG_GUARD_SECONDS)", []),
        ("subprocess.run(command, check=True)", []),
        ("runner.run(folder, timeout=1)", []),
        ("run(command, timeout=1)", []),
        ("event.wait()", []),
        ("', '.join(names)", []),
        ("' '.join('ab')", []),
    ],
)
def test_a_number_of_seconds_is_found_where_a_test_waits(call: str, found: list[str]) -> None:
    """A wait with a number is found; a named limit, no limit and a joined text are not.

    Parameters
    ----------
    call : str
        One line of a test.
    found : list[str]
        What the search returns for it.
    """
    assert numeric_limits(call) == found


def test_no_test_waits_for_a_number_of_seconds() -> None:
    """Every wait outside the Windows tests, which run on a machine of their own, is shared."""
    files = [
        path
        for path in sorted(Path(__file__).parent.rglob("*.py"))
        if not path.name.startswith("test_windows_")
    ]
    assert Path(__file__) in files
    waits = {path.name: numeric_limits(path.read_text(encoding="utf-8")) for path in files}
    assert {name: calls for name, calls in waits.items() if calls} == {}


def test_no_tool_waits_for_a_number_of_seconds() -> None:
    """Every command that a tool calls has the shared limit or a limit from its caller."""
    files = sorted((ROOT / "tools").rglob("*.py"))
    assert ROOT / "tools" / "check_consumer_outputs.py" in files
    waits = {path.name: numeric_limits(path.read_text(encoding="utf-8")) for path in files}
    assert {name: calls for name, calls in waits.items() if calls} == {}


@pytest.mark.parametrize(
    "seconds",
    [
        command_limit.COMMAND_SECONDS,
        check_consumer_outputs.COMMAND_SECONDS,
        check_project_memory_privacy.COMMAND_SECONDS,
    ],
)
def test_the_tools_share_one_limit_below_the_one_of_the_tests(seconds: int) -> None:
    """A tool names the command that hangs before the test that waits for the tool ends it.

    Parameters
    ----------
    seconds : int
        The limit that one such module states.
    """
    assert seconds == command_limit.COMMAND_SECONDS
    assert DEFAULT_COMMAND_TIMEOUT_SECONDS < seconds < HANG_GUARD_SECONDS


def test_a_test_that_hangs_is_named_and_goes_on(tmp_path: Path) -> None:
    """The settings of this repository print where it stands, and the test still passes.

    Parameters
    ----------
    tmp_path : Path
        Where the slow test is.
    """
    slow = tmp_path / "test_slow.py"
    slow.write_text("import time\n\n\ndef test_slow():\n    time.sleep(3)\n", encoding="utf-8")
    settings = ["-c", str(ROOT / "pyproject.toml"), "-o", "faulthandler_timeout=1"]
    options = ["-q", "-p", "no:cacheprovider", "-p", "no:cov", "--rootdir", str(tmp_path)]
    ended = subprocess.run(
        [sys.executable, "-m", "pytest", *settings, *options, str(slow)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    assert ended.returncode == 0, ended.stdout
    assert f'File "{slow}", line 5 in test_slow' in ended.stderr


def test_a_hanging_test_is_named_well_before_its_hosted_job_ends() -> None:
    """Otherwise the job ends first, and its log does not say which test it was."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    seconds = project["tool"]["pytest"]["ini_options"]["faulthandler_timeout"]
    jobs = read_workflow(ROOT / ".github" / "workflows" / "ci-tests.yml")["jobs"]
    minutes = {name: jobs[name]["timeout-minutes"] for name in ("test", "test-types", "native")}
    assert all(0 < seconds <= limit * 60 / 2 for limit in minutes.values()), minutes
