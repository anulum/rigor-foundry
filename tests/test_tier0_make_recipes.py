# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the recipes that a workflow runs through Make
"""Follow what a workflow runs through Make, and nothing that it does not run.

GNU Make itself is the reference: it prints the commands of the same Makefile, and the
reader has to find the same ones.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import evaluate_core_rows
from rigor_foundry.tier0_make_recipes import (
    LONGEST_EXPANSION,
    recipes_run_by,
    with_included_files,
)
from rigor_foundry.tier0_rules_c import has_docstring_enforcement
from rigor_foundry.tier0_workflow_yaml import workflow_run_blocks

MAKEFILE = """\
PYTHON ?= python3
export FLAGS := --strict
TOOLS = $(PYTHON) -m tools
override EXTRA += one
override EXTRA += two
EXTRA ?= three
DOCUMENTS = docs
.PHONY: ci lint
%.html: %.md
\techo page

ci: lint\\
\t$(DOCUMENTS) | prepare
\t@echo done
lint:
\t@$(TOOLS).lint $(FLAGS)
\t-ruff check src \\
\t  tests

\t+true $(EXTRA) ${PYTHON}
docs: ; $(PYTHON) -m mkdocs build
docs: links
links::
\techo links
prepare:
\t$(MAKE) --no-print-directory tools-ready
tools-ready:
\techo ready costs $$5
first second:
\techo both
ci: first
one.txt two.txt: %.txt: links
\techo text
ifdef CI
  ONLY = hosted
endif
  indented: links
\techo indented
release:
\ttwine upload dist/*
"""
"""Every form that the reader knows, and a recipe that no other one reaches.

Make runs a line with ``+`` even when it only prints, so that line does nothing.
"""


def printed_by_make(folder: Path, *targets: str) -> set[str]:
    """Return the commands that GNU Make prints for the targets without running them.

    Parameters
    ----------
    folder : Path
        Takes the Makefile.
    *targets : str
        The targets; none for the default goal.

    Returns
    -------
    set[str]
        The commands without the calls of Make and with single spaces.
    """
    (folder / "Makefile").write_text(MAKEFILE, encoding="utf-8")
    printed = subprocess.run(
        ["make", "--dry-run", "--no-print-directory", *targets],
        cwd=folder,
        check=True,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
    ).stdout
    joined = printed.replace("\\\n", " ")
    commands = {" ".join(line.replace("$$", "$").split()) for line in joined.splitlines()}
    return {command for command in commands if not command.startswith("make ")}


@pytest.mark.parametrize(
    "targets",
    [
        ("ci",),
        ("docs", "first"),
        ("second",),
        ("two.txt",),
        ("indented",),
        ("release",),
        ("--silent", "UNUSED=1"),
        (),
    ],
)
def test_the_recipes_are_the_commands_that_make_prints(
    tmp_path: Path, targets: tuple[str, ...]
) -> None:
    """Prerequisites, variables, continued lines and calls of Make are followed as Make does.

    Parameters
    ----------
    tmp_path : Path
        Takes the Makefile.
    targets : tuple[str, ...]
        The targets that the workflow makes.
    """
    recipes = recipes_run_by(f"      - run: make {' '.join(targets)}\n", MAKEFILE)
    found = {" ".join(line.split()) for line in recipes.splitlines()}
    assert {line for line in found if "$(MAKE)" not in line} == printed_by_make(tmp_path, *targets)


@pytest.mark.parametrize(
    "commands",
    [
        "- run: make first",
        "- run: 'make first'",
        "- run: |\n    make first",
        "- run: |\n    make \\\n      first",
        "- run: cd . && make first",
        "- run: true; make first",
        "- run: if true; then make first; fi",
        "- run: if true; then true; else make first; fi",
        "- run: for i in 1; do make first; done",
        "- run: false || make first",
        "- run: (make first)",
        "- run: sudo make first",
        "- run: env CI=1 make first",
        "- run: time make first",
        "- run: CI=1 LANG=C make first",
        """- run: A="one two" B='three four'five C= make first""",
        "- run: make -j4 PYTHON=python first",
        '- run: make "first" > ci',
        "- run: make first < ci",
        "- run: $(MAKE) first",
        "- run: ${MAKE} first",
        "- run: make first missing",
    ],
)
def test_a_call_of_make_is_found_in_a_step(commands: str) -> None:
    """The step makes the target, whatever stands before or after the call.

    Parameters
    ----------
    commands : str
        The step.
    """
    assert recipes_run_by(commands, MAKEFILE) == "echo both"


@pytest.mark.parametrize(
    "commands",
    [
        "",
        "- run: sudo apt-get install -y git make first",
        "- run: |\n    apt-get install \\\n    make first",
        "- run: cmake first",
        "- run: makefile first",
        "- run: ./make first",
        "- run: undo make first",
        "- run: make -C other first",
        "- run: make --directory=other first",
        "- run: make -f other.mk first",
        "- run: make --file=other.mk first",
        "- run: make --makefile=other.mk first",
        "- run: make --eval='first:' first",
        "- run: make ${{ matrix.target }}",
        "- run: make missing",
        "- name: They make first things first",
    ],
)
def test_nothing_is_read_that_the_step_does_not_make(commands: str) -> None:
    """Another program, another Makefile, an unknown target and a sentence run no recipe.

    Parameters
    ----------
    commands : str
        The step.
    """
    assert recipes_run_by(commands, MAKEFILE) == ""


@pytest.mark.parametrize(
    ("makefile", "recipes"),
    [
        (".DEFAULT_GOAL := b\na:\n\techo a\nb:\n\techo b\n", "echo b"),
        (".PHONY: b a\na:\n\techo a\nb:\n\techo b\n", "echo a"),
        ("%.a: %.b\n\techo rule\na:\n\techo a\n", "echo a"),
        ("a: A := 1\na:\n\techo a\n", "echo a"),
        ("a: A = b\na:\n\techo a\nb:\n\techo b\n", "echo a"),
        ("a: A = x:b\na:\n\techo a\nb:\n\techo b\n", "echo a"),
        ("$(N) = b:c\na:\n\techo a\n", "echo a"),
        ("A = x\nA = y\na:\n\techo $(A)\n", "echo y"),
        ("A = x\nB = y\nA +=$(B)\na:\n\techo $(A)\n", "echo x y"),
        ("ifdef CI\na:\n\techo a\nendif\n", "echo a"),
        ("a:\nifdef CI\n\techo a\nelse\n\techo b\nendif\n", "echo a\necho b"),
        ("a:\nifeq (1,$(CI))\n\techo a\nendif\n\n\techo b\n", "echo a\necho b"),
        ("a:\nifneq ($(CI),)\n\techo a\nendif\n", "echo a"),
        ("a:\nifndef CI\n\techo a\nendif\n", "echo a"),
        ("a:\n\techo a\ninclude other.mk\n\techo lost\n", "echo a"),
        ("a:\n\techo a\ndefine TEXT\n\techo lost\nendef\n", "echo a"),
        ("a:\n\techo a\nVALUE = 1\n\techo lost\n", "echo a"),
        ("a: a\n\techo a\n\t$(MAKE) a\n", "echo a\n$(MAKE) a"),
        ("A = $(A)\na:\n\techo $(A) $(B)\n", "echo $(A) $(B)"),
        ("$(NAME): b\n\techo unknown\n", "echo unknown"),
        ("X =\n$(X):\n\techo a\n", ""),
        ("\techo a\n", ""),
        ("", ""),
    ],
)
def test_a_default_goal_and_unusual_lines_are_read(makefile: str, recipes: str) -> None:
    """A goal without a name, a setting for one target, a condition and a loop are no obstacle.

    Parameters
    ----------
    makefile : str
        The Makefile.
    recipes : str
        What the call without a target runs.
    """
    assert recipes_run_by("- run: make\n", makefile) == recipes


def test_a_recipe_can_call_the_default_goal() -> None:
    """A call of Make without a target inside a recipe makes the first target."""
    makefile = "a:\n\techo a\nb:\n\t$(MAKE)\n"
    assert recipes_run_by("- run: make b\n", makefile) == "$(MAKE)\necho a"


def test_the_variables_put_in_a_limited_text() -> None:
    """Forty lines that each double the one before would need a terabyte."""
    doubling = "".join(f"LINE{i + 1} = $(LINE{i})$(LINE{i})\n" for i in range(40))
    recipes = recipes_run_by("- run: make\n", f"LINE0 = x\n{doubling}a:\n\techo $(LINE40)\n")
    assert recipes.startswith("echo $(LINE")
    assert len(recipes) < LONGEST_EXPANSION
    long = "x" * 1_000
    many = f"A = {long}\na:\n" + "\techo ${A}\n" * (2 * LONGEST_EXPANSION // 1_000)
    lines = recipes_run_by("- run: make\n", many).split("\n")
    assert lines[0] == f"echo {long}"
    assert lines[-1] == "echo ${A}"
    assert lines.count(f"echo {long}") == LONGEST_EXPANSION // 1_000
    appended = f"A += {long}\n" * (LONGEST_EXPANSION // 1_000) + "a:\n\techo $(A)\n"
    assert len(recipes_run_by("- run: make\n", appended)) < LONGEST_EXPANSION // 10


@pytest.mark.parametrize(
    ("commands", "makefile"),
    [
        ("make ", "a:\n\techo a\n"),
        ("run: make a\n", "a:\n\techo a\n"),
        ("A=1 ", "a:\n\techo a\n"),
        ("run:", "a:\n\techo a\n"),
        ("make\n", "a "),
        ("make\n", "a: a\n"),
        ("make\n", "a:\n"),
        ("make\n", "export "),
        ("make\n", "$(A"),
        ("make\n", "\t$(MAKE) a\n"),
        ("make\n", "\\\n"),
        ("make\n", "a: b: "),
        ("make\n", "ifdef "),
        (";A=1", "a:\n"),
        (';A="', "a:\n"),
        (";A='1 ", "a:\n"),
        ("make a\n", "A += 1\n"),
        ("make a\n", "A += $(A)\n"),
    ],
)
def test_a_hostile_text_is_read_in_linear_time(commands: str, makefile: str) -> None:
    """Twice the text takes about twice as long, whatever it repeats.

    Parameters
    ----------
    commands : str
        What the workflow repeats.
    makefile : str
        What the Makefile repeats.
    """
    spent: list[float] = []
    for size in (100_000, 400_000):
        texts = [part * (size // len(part)) for part in (commands, makefile)]
        started = time.process_time()
        recipes_run_by(texts[0], f"a:\n{texts[1]}")
        spent.append(time.process_time() - started)
    assert spent[1] < 10 * spent[0] + 0.1


def test_many_targets_that_share_a_recipe_are_read_in_linear_time() -> None:
    """A recipe is held once, however many targets it has, and is given once."""
    spent: list[float] = []
    for size in (10_000, 40_000):
        targets = " ".join(f"t{number}" for number in range(size))
        makefile = f"{targets}: {targets}\n" + "\techo a\n" * size
        started = time.process_time()
        recipes = recipes_run_by(f"make {targets}\n", makefile)
        spent.append(time.process_time() - started)
        assert recipes.count("echo a") == size
    assert spent[1] < 10 * spent[0] + 0.1


def test_the_rows_read_what_the_workflow_makes(tmp_path: Path) -> None:
    """A row about the hosted runs is met by a recipe that a workflow makes, not by another.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    makefile = "ci:\n\tcargo doc --no-deps\nother:\n\tpytest --nbmake notebooks\n"
    files = {
        "Cargo.toml": '[package]\nname = "demo"\nversion = "1.0.0"\n',
        "notebooks/demo.ipynb": "{}\n",
        "src/lib.rs": "pub fn demo() {}\n",
        "Makefile": makefile,
    }
    rows = {}
    for target in ("ci", "other", "none"):
        workflow = f"on: push\njobs:\n  a:\n    steps:\n      - run: make {target}\n"
        view = release_view(tmp_path / target, {**files, ".github/workflows/ci.yml": workflow})
        found = evaluate_core_rows(view)
        rows[target] = (found["C12"], found["C30"])
    assert rows == {"ci": ("y", "gap"), "other": ("gap", "y"), "none": ("gap", "gap")}


def test_an_included_file_stands_in_the_place_of_its_line() -> None:
    """Each named file is read once, in the order of the lines, and no deeper."""
    files = {
        "a.mk": "NAME = a\ninclude deeper.mk",
        "b.mk": "b:\n\techo $(NAME)",
        "c.mk": "c:",
        "deeper.mk": "deeper:",
    }
    makefile = (
        "NAME = none\ninclude a.mk b.mk b.mk\n-include\tc.mk a.mk\nsinclude missing.mk\n"
        "all:\n\tinclude c.mk\nincluded.txt: c\n"
    )
    asked: list[str] = []

    def read(path: str) -> str:
        asked.append(path)
        return files.get(path, "")

    assert with_included_files(makefile, read) == (
        "NAME = none\nNAME = a\ninclude deeper.mk\nb:\n\techo $(NAME)\nc:\n\n"
        "all:\n\tinclude c.mk\nincluded.txt: c\n"
    )
    assert asked == ["a.mk", "b.mk", "c.mk", "missing.mk"]


def test_the_view_reads_an_included_file_without_its_remarks(tmp_path: Path) -> None:
    """The recipe of an included file counts, a remark in it does not.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    files = {
        "Makefile": "include .make/quality.mk\n",
        ".make/quality.mk": "ci:\n\tpytest\n#\tpydoclint src\n",
        ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: make ci\n",
    }
    view = release_view(tmp_path / "repository", files)
    assert view.recipes == "pytest"
    assert view.wf.endswith("\npytest")


def test_the_docstring_row_follows_make_to_the_checker(tmp_path: Path) -> None:
    """The commands of a step include the recipe, so its call of pydoclint counts.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    files = {
        "pyproject.toml": '[project]\nname = "demo"\n[tool.ruff.lint]\nselect = ["D"]\n'
        '[tool.ruff.lint.pydocstyle]\nconvention = "numpy"\n',
        "Makefile": "PYTHON = python3\nci: docstrings\ndocstrings:\n\t@pydoclint src\n",
        ".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: make ci\n",
    }
    view = release_view(tmp_path / "repository", files)
    assert workflow_run_blocks(view) == ["pydoclint src", "make ci"]
    assert has_docstring_enforcement(view)
