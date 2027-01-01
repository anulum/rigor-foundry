# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the core rows for Lean proofs beside a program
"""Ask the core rows about repositories that hold Lean proofs, alone and beside a program."""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import (
    evaluate_core_rows,
    out_of_scope_languages,
    unjudged_languages,
)

PROGRAM = {
    "pyproject.toml": '[project]\nname = "demo"\nrequires-python = ">=3.12"\n',
    "src/demo/rank.py": "RANK = 1\n",
}
PROOFS = {
    "Rank.lean": "theorem rank : 1 = 1 := rfl\n",
    "proofs/lean-toolchain": "leanprover/lean4:v4.37.1\n",
    "proofs/A.lean": (
        "/-- info: 'a' does not depend on any axioms -/\n#guard_msgs in #print axioms a\n"
    ),
    ".github/workflows/proofs.yml": (
        "on: push\njobs:\n  lean:\n    steps:\n      - run: lake build --wfail\n"
    ),
}

# The table that was reviewed for proofs, written out here on purpose: a row that moves to
# another group in the code must fail a test.
NEVER_OF_PROOFS = {"C08", "C18", "C19", "C20", "C21", "C22", "C31", "C34"}
"""Rows that nobody asks of proofs beside a program, whatever a job does with them."""

OPEN_FOR_LEAN_ALONE = {
    *("C02", "C05", "C07", "C18", "C19", "C20", "C21"),
    *("C22", "C23", "C24", "C29", "C31", "C32", "C34"),
}
"""Every row whose marker knows no Lean. C08 is none of them without a package."""


@pytest.mark.parametrize("table", [True, False], ids=["with a project table", "without"])
def test_proofs_answer_the_rows_that_have_a_meaning_for_them(tmp_path: Path, table: bool) -> None:
    """A job that refuses an open proof answers more rows than one that only builds.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    table : bool
        Whether the repository has a ``[project]`` table.
    """
    files = (
        {**PROGRAM, **PROOFS} if table else {**PROGRAM, "pyproject.toml": "[tool.x]\n", **PROOFS}
    )
    view = release_view(tmp_path / "proved", files)
    rows = evaluate_core_rows(view)
    assert {row: v for row, v in unjudged_languages(view, rows).items() if "lean" in v} == {
        "C23": ("lean",),
    }
    outside = out_of_scope_languages(view, rows)
    assert outside.keys() == NEVER_OF_PROOFS | {"C02", "C05", "C32"}
    # Without a table no package holds the Python code, so its interface is not asked either.
    tools = set() if table else {"python"}
    assert outside["C08"].keys() == {"lean"} | tools
    others = (reasons for row, reasons in outside.items() if row != "C08")
    assert all(reasons.keys() == {"lean"} and reasons["lean"] for reasons in others)
    documented = {"proofs/lakefile.toml": 'leanOptions = { "weak.linter.missingDocs" = true }\n'}
    view = release_view(tmp_path / "documented", {**files, **documented})
    assert "C23" not in unjudged_languages(view, evaluate_core_rows(view))


@pytest.mark.parametrize(
    ("sources", "asked"),
    [
        ({"Rank.lean": "def one := 1\ntheorem rank : one = 1 := rfl\n"}, True),
        ({"Rank.lean": "@[simp] private abbrev N := Nat\nexample : N = Nat := rfl\n"}, True),
        ({"Rank.lean": 'notation "one" => 1\ntheorem rank : one = 1 := rfl\n'}, True),
        (
            {
                "Rank.lean": "import Kit.Mid\ntheorem rank : one = 1 := rfl\n",
                "proofs/Kit/Mid.lean": "public import Kit.Model\nimport Rank\n",
                "proofs/Kit/Model.lean": "inductive Kind where | a\n",
            },
            True,
        ),
        ({"Rank.lean": "def main : IO Unit := pure ()\n"}, True),
        (
            {
                "Rank.lean": "import Init\n-- def one := 1\ntheorem rank : 1 = 1 := rfl\n"
                'elab "#check_all" : command => pure ()\n',
                "proofs/Check.lean": "import Lean\ndef main : IO Unit := pure ()\n",
                "proofs/More.lean": "import Rank\ntheorem more : 2 = 2 := rfl\n",
            },
            False,
        ),
    ],
    ids=["def", "abbrev", "notation", "imported", "no theorem", "a checker beside the proofs"],
)
def test_mutation_is_asked_of_proofs_about_a_definition_of_the_repository(
    tmp_path: Path, sources: dict[str, str], asked: bool
) -> None:
    """A change of a definition can go unnoticed; one of a proof that compiles changes nothing.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    sources : dict[str, str]
        The Lean sources beside the one that compares the axioms.
    asked : bool
        Whether the row stays open for Lean.
    """
    view = release_view(tmp_path / "proved", {**PROGRAM, **PROOFS, **sources})
    rows = evaluate_core_rows(view)
    assert rows["C11"] == "y"
    assert ("C05" in unjudged_languages(view, rows)) is asked
    assert ("C05" in out_of_scope_languages(view, rows)) is not asked


@pytest.mark.parametrize(
    ("script", "text", "runs", "met"),
    [
        ("tools/lean_mutation_gate.py", "MODULE = 'Rank.lean'\n", True, True),
        ("scripts/mutation.sh", "lake build --wfail\n", True, True),
        ("tools/lean_mutation_gate.py", "MODULE = 'Rank.lean'\n", False, False),
        ("tools/mutation_gate.py", "MODULE = 'src/demo/rank.py'\n", True, False),
        ("tools/change.py", "MODULE = 'Rank.lean'\n", True, False),
    ],
    ids=["a program", "a script", "nobody starts it", "it changes Python", "another name"],
)
def test_a_hosted_run_that_changes_definitions_meets_the_row(
    tmp_path: Path, script: str, text: str, runs: bool, met: bool
) -> None:
    """A job has to start a tool of the repository that changes the Lean sources.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    script : str
        Where the tool stands.
    text : str
        What the tool says.
    runs : bool
        Whether a job starts it.
    met : bool
        Whether the row is met for Lean.
    """
    program = "bash" if script.endswith(".sh") else "python"
    step = f"      - run: {program} {script}\n" if runs else ""
    workflow = ".github/workflows/proofs.yml"
    sources = {
        "Rank.lean": "def rank := 1\ntheorem rank_one : rank = 1 := rfl\n",
        script: text,
        workflow: PROOFS[workflow] + step,
    }
    view = release_view(tmp_path / "proved", {**PROGRAM, **PROOFS, **sources})
    rows = evaluate_core_rows(view)
    assert ("lean" not in unjudged_languages(view, rows).get("C05", ())) is met
    assert "C05" not in out_of_scope_languages(view, rows)


def test_a_build_that_takes_an_open_proof_answers_less(tmp_path: Path) -> None:
    """Without the refusal of a warning, properties and warnings are no longer answered.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    workflow = ".github/workflows/proofs.yml"
    lax = {workflow: PROOFS[workflow].replace(" --wfail", "")}
    view = release_view(tmp_path / "lax", {**PROGRAM, **PROOFS, **lax})
    rows = evaluate_core_rows(view)
    assert rows["C11"] == "check"
    assert out_of_scope_languages(view, rows).keys() == NEVER_OF_PROOFS
    left_out = unjudged_languages(view, rows)
    assert {row for row, languages in left_out.items() if "lean" in languages} == {
        *("C02", "C05", "C07", "C23", "C24", "C29", "C32"),
    }


def test_a_repository_in_lean_alone_has_no_row_taken_out(tmp_path: Path) -> None:
    """Its programs are written in Lean, so every row stays open for them.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    view = release_view(tmp_path / "lean", PROOFS)
    rows = evaluate_core_rows(view)
    assert out_of_scope_languages(view, rows) == {}
    assert unjudged_languages(view, rows).keys() == OPEN_FOR_LEAN_ALONE
