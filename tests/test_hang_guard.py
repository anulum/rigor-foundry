# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests wait for what they start with one shared limit
"""A number of seconds beside a started program makes a test depend on how busy the host is."""

import ast
from pathlib import Path

import pytest

_STARTS = frozenset({"run", "call", "check_call", "check_output"})
_WAITS = frozenset({"wait", "communicate", "join", "result"})


def numeric_limits(source: str) -> list[str]:
    """Return the calls that wait for a child, thread or event with a number of seconds.

    Parameters
    ----------
    source : str
        The Python source of one test file.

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
