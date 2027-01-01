# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of which programs commands start
"""Run commands with a real shell and compare what ran with what the reader names."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from rigor_foundry.tier0_started_programs import (
    as_line,
    programs,
    script_commands,
    script_nodes,
    script_programs,
)


@pytest.mark.parametrize(
    ("command", "ran"),
    [
        ("tools/gate.sh", True),
        ("./tools/gate.sh --now", True),
        ("bash tools/gate.sh", True),
        ("bash -eu -o pipefail tools/gate.sh", True),
        ("bash -euo pipefail tools/gate.sh", True),
        ("bash -u tools/gate.sh", True),
        ("bash +e -O extglob tools/gate.sh", True),
        ("A=1 B='2 3' env -u A C=4 bash tools/gate.sh", True),
        ("env -iu A bash tools/gate.sh", True),
        ("env -S 'bash tools/gate.sh'", True),
        ("timeout -k 5 60s nice -n 5 tools/gate.sh", True),
        ("timeout -s INT 60 stdbuf -o L tools/gate.sh", True),
        ("xargs -n 1 -P 2 tools/gate.sh < /dev/null", True),
        ("exec -a other bash tools/gate.sh", True),
        ("command -p tools/gate.sh", True),
        ("true && time tools/gate.sh", True),
        ("if tools/gate.sh; then true; else false; fi", True),
        ("while ! tools/gate.sh; do true; done", True),
        ("{ . tools/gate.sh; }", True),
        ('echo "found: $(tools/gate.sh)"', True),
        ("echo `tools/gate.sh`", True),
        ("(cd . && tools/gate.sh) | cat", True),
        ('bash -c "cd . && tools/gate.sh"', True),
        ("eval 'tools/gate.sh'", True),
        ("python tools/gate.py", True),
        ("python -u -X utf8 -W error tools/gate.py", True),
        ("python -O tools/gate.py", True),
        ("python -s tools/gate.py", True),
        ("python -bW error tools/gate.py", True),
        ("python -m tools.gate", True),
        ("python -um tools.gate", True),
        ("echo tools/gate.sh | xargs -n 1 cat", False),
        ("cat tools/gate.sh tools/gate.py", False),
        ("echo 'a; tools/gate.sh'", False),
        ("echo a \\; tools/gate.sh", False),
        ("test -x tools/gate.sh", False),
        ("[ -f tools/gate.sh ]", False),
        ("chmod +x tools/gate.sh", False),
        ("bash -n tools/gate.sh", False),
        ("bash --rcfile tools/gate.sh -c true", False),
        ("command -v tools/gate.sh", False),
        ("python -c 'print(1)' tools/gate.py", False),
        ("python -Ic 'print(1)' tools/gate.py", False),
        ("python -m tokenize tools/gate.py", False),
        ("python -Im tokenize tools/gate.py", False),
    ],
)
def test_the_reader_names_what_the_shell_runs(tmp_path: Path, command: str, ran: bool) -> None:
    """A script leaves a mark when it runs, and exactly then the reader names it.

    Parameters
    ----------
    tmp_path : Path
        Where the scripts are.
    command : str
        The command.
    ran : bool
        Whether it runs one of the two scripts.
    """
    folder = tmp_path / "tools"
    folder.mkdir()
    (folder / "gate.sh").write_text("#!/bin/sh\ntouch ran\n", encoding="utf-8")
    (folder / "gate.sh").chmod(0o755)
    (folder / "gate.py").write_text("open('ran', 'w').close()\n", encoding="utf-8")
    path = f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"
    # With the root of this repository in the search path, ``-m`` would find its ``tools`` first.
    outside = {name: value for name, value in os.environ.items() if name != "PYTHONPATH"}
    subprocess.run(
        ["bash", "-c", command],
        cwd=tmp_path,
        env={**outside, "PATH": path},
        capture_output=True,
        check=True,
        timeout=HANG_GUARD_SECONDS,
    )
    assert (tmp_path / "ran").exists() is ran
    named = {word.removeprefix("./") for word in programs(command)}
    assert bool(named & {"tools/gate.sh", "tools/gate.py"}) is ran


@pytest.mark.parametrize(
    ("commands", "named"),
    [
        ("uv run --frozen --with x -p 3.12 python tools/a.py", ["tools/a.py"]),
        ("uv run -w x -p 3.12 --group dev tools/a.py", ["tools/a.py"]),
        ("poetry run coverage run --branch tools/a.py", ["tools/a.py"]),
        ("poetry -C x run coverage run -p --source src tools/a.py", ["tools/a.py"]),
        ("conda run -n x --cwd y python -u tools/a.py", ["tools/a.py"]),
        ("hatch -e x run pdm run -p y pixi run -e z tools/a.sh", ["tools/a.sh"]),
        ("python -m coverage run -m tools.a", ["tools/a.py"]),
        ("python -m mypy tools/a.py", ["mypy.py"]),
        ("uv run mypy tools/a.py", ["mypy"]),
        ("sudo -u other /usr/bin/python3.12 tools/a.py", ["tools/a.py"]),
        ("xvfb-run -a -s '-screen 0 9x9x24' tools/a.sh", ["tools/a.sh"]),
        ("${{ matrix.python }} ${{ github.workspace }}/tools/a.py", ["$/tools/a.py"]),
        ("$PYTHON tools/a.py; ${SHELL} tools/a.sh", ["tools/a.py", "tools/a.sh"]),
        ("${PYTHON} -W error tools/a.py; $PYTHON -c tools/a.py", ["tools/a.py"]),
        ('"$pixi" run -e x tools/a.sh', ["tools/a.sh"]),
        ("$(PYTHON) -m pytest tools/a.py", ["PYTHON", "pytest.py"]),
        ("$(PYTHON) -c 'import a; a.b(\"tools/a.py\")'", ["PYTHON"]),
        ("shellcheck tools/a.sh\nruff check tools/a.py", ["shellcheck", "ruff"]),
        ("python", []),
        ("python -m", [".py"]),
        ("env A=1", []),
        ("", []),
    ],
)
def test_launchers_stand_before_the_program(commands: str, named: list[str]) -> None:
    """The program comes behind launchers, their options, variables and expressions."""
    assert list(programs(commands)) == named


@pytest.mark.parametrize(
    ("code", "named"),
    [
        ('subprocess.run(["tools/a.sh", "--now"], check=True)', ["tools/a.sh"]),
        ('subprocess.run([sys.executable, "tools/a.py"])', ["tools/a.py"]),
        ('subprocess.run([sys.executable, "-m", "tools.a"])', ["tools/a.py"]),
        ('subprocess.run([str(ROOT / "tools/a.sh")])', ["tools/a.sh"]),
        ('subprocess.run([f"{ROOT}/tools/a.sh", *more])', ["/tools/a.sh"]),
        ('subprocess.run([tool, "tools/a.py"])', ["?"]),
        ('CHECKS = [Check("a", (PYTHON, "tools/a.py", "--json"))]', ["tools/a.py"]),
        ('CHECKS = [(python3, "-m", "tools.a"), (pythonic, "tools/b.py")]', ["tools/a.py"]),
        ('os.system("cd ci && ./a.sh")', ["cd", "./a.sh"]),
        ('os.system(shlex.join(shlex.split("tools/a.sh --now")))', ["tools/a.sh"]),
        ('names = text.split("tools/a.sh or not")', []),
        ('starters["shell"]("tools/a.sh")', []),
        ('subprocess.run(["bash", "-c", "cd ci && ./a.sh"])', ["cd", "./a.sh"]),
        ('session.run("python", "tools/a.py")', ["tools/a.py"]),
        ('CHECKS = {"a": ("python3", "tools/a.py"), "b": ["ruff", "check"]}', ["tools/a.py"]),
        ('FILES = ["tools/a.sh", "tools/b.sh"]', []),
        ('raise ValueError("tools/a.sh", ())', []),
        ("subprocess.run()", []),
        ('os.system("tools/a.sh || true")', []),
        ("def (", []),
    ],
)
def test_a_python_script_starts_what_it_calls(code: str, named: list[str]) -> None:
    """A call starts its command, and a list alone counts only with an interpreter in front."""
    assert list(dict.fromkeys(script_programs(script_nodes(code)))) == named


def test_a_word_that_the_script_puts_together_keeps_its_path() -> None:
    """Other words that no text gives are a question mark, so the length stays right."""
    nodes = script_nodes('run(["make", target, ROOT / "ci/a.mk", ["x"], 3])')
    assert (["make", "?", "ci/a.mk", "?", "?"], True) in list(script_commands(nodes))


@pytest.mark.parametrize(
    ("words", "line"),
    [
        (["check", r"--exclude=\.git|tests", "src"], r"check --exclude=\.git?tests src"),
        (["python", "-c", "import a\ncheck src || true"], "python -c import a?check src ?? true"),
        (["cd ci && check src || true"], "cd ci && check src || true"),
        (["/bin/bash", "-c", "check src || true"], "/bin/bash -c check src || true"),
        ([], ""),
    ],
)
def test_only_a_shell_reads_the_signs_of_a_shell(words: list[str], line: str) -> None:
    """A word of a list reaches the program as it stands, so a sign in it ends no command."""
    assert as_line(words) == line
