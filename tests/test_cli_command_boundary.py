# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the command line loads the command that it runs
"""Hold the table of commands against the modules that add them, and the start of each command.

``rigor --help`` and a wrong command are answered from the table alone. These checks compare the
table with what the modules really add, so a changed command cannot leave an old line there.
"""

from __future__ import annotations

import argparse
import ast
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from rigor_foundry import cli, cli_commands
from rigor_foundry.cli import main
from rigor_foundry.cli_commands import COMMAND_GROUPS, COMMANDS


def _run(*arguments: str) -> tuple[int, str, str, set[str]]:
    """Run the command line in a new interpreter: status, output, errors, package modules."""
    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import atexit, sys\n"
            "from rigor_foundry.cli import main\n"
            "atexit.register(lambda: print(*(name for name in sys.modules"
            " if name.startswith('rigor_foundry.')), sep='\\n', file=open(sys.argv.pop(), 'w')))\n"
            "raise SystemExit(main(sys.argv[1:-1]))",
            *arguments,
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=HANG_GUARD_SECONDS,
    )
    loaded = Path(arguments[-1]).read_text(encoding="utf-8").split()
    return (
        completed.returncode,
        completed.stdout,
        completed.stderr,
        {name.removeprefix("rigor_foundry.") for name in loaded},
    )


def test_the_table_names_what_each_module_adds() -> None:
    """Names, order and lines of help are those of the real parsers, group by group."""
    for group in COMMAND_GROUPS:
        subparsers = argparse.ArgumentParser().add_subparsers()
        group.add(subparsers)
        added = {action.dest: action.help for action in subparsers._get_subactions()}
        assert list(added.items()) == list(group.summaries.items())
    assert sum(len(group.summaries) for group in COMMAND_GROUPS) == len(COMMANDS)


def test_every_command_comes_from_its_own_cli_module() -> None:
    """The entry point adds no command itself, and the table reads only ``*_cli`` modules."""
    tree = ast.parse(Path(cli.__file__).read_text(encoding="utf-8"))
    assert [
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name.endswith("_command")
    ] == []
    table = ast.parse(Path(cli_commands.__file__).read_text(encoding="utf-8"))
    inside = [
        node.module or ""
        for function in table.body
        if isinstance(function, ast.FunctionDef)
        for node in ast.walk(function)
        if isinstance(node, ast.ImportFrom)
    ]
    assert len(set(inside)) >= len(COMMAND_GROUPS)
    assert all(module.endswith("_cli") for module in inside)


@pytest.mark.parametrize(
    ("arguments", "status"),
    [(["--version"], 0), (["--help"], 0), (["-h"], 0), (["no-such-command"], 2), ([], 2)],
)
def test_an_answer_from_the_table_reads_no_module_of_a_command(
    arguments: list[str], status: int, tmp_path: Path
) -> None:
    """The version, the general help and a wrong command need the names alone."""
    found, output, errors, loaded = _run(*arguments, str(tmp_path / "loaded"))
    assert found == status
    assert loaded == {
        "cli",
        "cli_commands",
        "cli_parsers",
        "public_names",
        "render_output",
        "version",
    }
    if arguments in (["--help"], ["-h"]):
        assert all(f"    {name}" in output for name in COMMANDS)
    if arguments == ["no-such-command"]:
        assert all(name in errors for name in COMMANDS)


@pytest.mark.parametrize(
    ("command", "module"),
    [("contract", "stable_contract_cli"), ("release-stage", "release_stage_cli")],
)
def test_a_command_loads_its_own_module_and_no_other_command(
    command: str, module: str, tmp_path: Path
) -> None:
    """The scanner and the modules of other commands stay unread."""
    status, output, _, loaded = _run(command, "--help", str(tmp_path / "loaded"))
    assert status == 0
    assert output.startswith(f"usage: -c {command} ")
    assert module in loaded
    assert {name for name in loaded if name.endswith("_cli")} == {module}
    assert "scanner" not in loaded


@pytest.mark.parametrize(("option", "answer"), [("--vers", "rigor "), ("--he", "usage: ")])
def test_a_shortened_option_keeps_its_meaning(
    option: str, answer: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The parser completes a shortened option as before, whatever follows it."""
    with pytest.raises(SystemExit) as end:
        main([option, "contract", "--unknown"])
    assert end.value.code == 0
    assert capsys.readouterr().out.startswith(answer)


def test_two_dashes_before_a_command_are_left_to_the_parser(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Some versions of Python refuse them here and others pass over them to the command."""
    assert main(["contract"]) == 0
    direct = capsys.readouterr().out
    status: object
    try:
        status = main(["--", "contract"])
    except SystemExit as end:
        status = end.code
    printed = capsys.readouterr()
    if status == 0:
        assert printed.out == direct
    else:
        assert status == 2
        assert "invalid choice: '--'" in printed.err
