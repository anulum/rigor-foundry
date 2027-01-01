# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of what counts as a run of mutation tests
"""Ask whether a hosted job changes the source and ends when no test notices.

Every repository here is committed with Git and read through the audit's own view.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import evaluate_core_rows, unjudged_languages

PYTHON = {"src/demo/rank.py": "RANK = 1\n"}
RUST = {"src/lib.rs": "pub const RANK: u8 = 1;\n", "Cargo.toml": '[package]\nname = "demo"\n'}
PROJECT = {"pyproject.toml": '[project]\nname = "demo"\nrequires-python = ">=3.12"\n'}
MUTMUT = "mutmut run --max-children 4\nmutmut results | diff - known.txt"
RECIPE = "change:\n\tmutmut run\n\tmutmut results | diff - known.txt\n"
COSMIC_RAY = "cosmic-ray exec a.toml a.sqlite\ncr-rate a.sqlite --fail-over 5"
MUTANTS = "cargo +1.101.0 mutants --no-shuffle"
JUDGED = "cargo mutants || true\ntest ! -s mutants.out/missed.txt"
OWN = "python -m tools.mutation_gate --config tools/mutation_targets.toml"
CHANGES_PYTHON = {
    "tools/mutation_gate.py": "TARGETS = 'tools/mutation_targets.toml'\n",
    "tools/mutation_targets.toml": 'path = "src/demo/rank.py"\n',
}
OWN_FOR_RUST = "bash tools/mutation_gate.sh"
CHANGES_RUST = {
    "tools/mutation_gate.sh": "sed -i s/1/2/ src/lib.rs\nif cargo test; then exit 1; fi\n"
}
CHANGES_BOTH = CHANGES_PYTHON | {"tools/mutant_paths.txt": "src/lib.rs\n"}


def _hosted(commands: str) -> dict[str, str]:
    """Return a workflow with one job that runs the commands in one step."""
    lines = "".join(f"          {line}\n" for line in commands.split("\n"))
    return {
        ".github/workflows/ci.yml": "on: push\njobs:\n  change:\n    runs-on: ubuntu-26.04\n"
        f"    steps:\n      - run: |\n{lines}"
    }


def _answer(root: Path, *parts: dict[str, str]) -> str:
    """Commit the files into a new repository and return its answer to the row."""
    files = {path: text for part in parts for path, text in part.items()}
    return evaluate_core_rows(release_view(root / "repository", files))["C05"]


@pytest.mark.parametrize(
    ("source", "commands", "files"),
    [
        (PYTHON, MUTMUT, {}),
        (PYTHON, MUTMUT.replace("results", "export-cicd-stats"), {}),
        (PYTHON, "python -m mutmut run\nmutmut results > a.txt", {}),
        (PYTHON, COSMIC_RAY, {}),
        (PYTHON, "make change", {"Makefile": RECIPE}),
        (PYTHON, "bash ci/change.sh", {"ci/change.sh": f"{MUTMUT}\n"}),
        (
            PYTHON,
            "pixi run change",
            {"pixi.toml": f"[tasks]\nchange = '{OWN}'\n"} | CHANGES_PYTHON,
        ),
        (PYTHON, OWN, CHANGES_PYTHON),
        (RUST, MUTANTS, {}),
        (RUST, JUDGED, {}),
        (RUST, OWN_FOR_RUST, CHANGES_RUST),
        (PYTHON | RUST, f"{MUTMUT}\n{MUTANTS}", {}),
        (PYTHON | RUST, OWN, CHANGES_BOTH),
    ],
)
def test_a_hosted_run_that_sees_what_survives_meets_the_row(
    tmp_path: Path, source: dict[str, str], commands: str, files: dict[str, str]
) -> None:
    """A tool by its name, or the repository's own, wherever the job finds the command.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    source : dict[str, str]
        The first-party source.
    commands : str
        What the hosted job runs.
    files : dict[str, str]
        What the commands need.
    """
    assert _answer(tmp_path, source, _hosted(commands), files) == "y"


@pytest.mark.parametrize(
    "parts",
    [
        (PYTHON, {"Makefile": f"change:\n\t{OWN}\n"}, CHANGES_PYTHON),
        (PYTHON, {"requirements-dev.in": "mutmut\n"}),
        (PYTHON, _hosted("mutmut run")),
        (PYTHON, _hosted("mutmut results")),
        (PYTHON, _hosted("echo mutmut run; echo mutmut results")),
        (PYTHON, _hosted("cosmic-ray exec a.toml a.sqlite")),
        (PYTHON, _hosted(f"{OWN} || true"), CHANGES_PYTHON),
        (PYTHON, {".github/workflows/mutation.yml": "on: push\n"}),
        (PYTHON, {"tests/test_mutation_guard.py": "CASES = 1\n"}),
        (RUST, _hosted("cargo install cargo-mutants --locked")),
        (RUST, _hosted("cargo mutants || true")),
        (PYTHON | RUST, _hosted("cargo mutants || true")),
    ],
)
def test_a_tool_that_ends_no_hosted_job_asks_for_a_check(
    tmp_path: Path, parts: tuple[dict[str, str], ...]
) -> None:
    """Nobody starts it, or nobody looks at what survived.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    parts : tuple[dict[str, str], ...]
        The first-party source and what the repository has of a tool.
    """
    assert _answer(tmp_path, *parts) == "check"


@pytest.mark.parametrize(
    "parts",
    [
        (PYTHON, _hosted(MUTANTS)),
        (PYTHON, _hosted(OWN_FOR_RUST), CHANGES_RUST),
        (RUST, _hosted(MUTMUT)),
        (RUST, _hosted(OWN), CHANGES_PYTHON),
        (PYTHON | RUST, _hosted(MUTMUT)),
        (PYTHON | RUST, _hosted(MUTANTS)),
    ],
)
def test_the_tool_of_another_language_leaves_the_row_open(
    tmp_path: Path, parts: tuple[dict[str, str], ...]
) -> None:
    """Every language of the source needs a run of its own.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    parts : tuple[dict[str, str], ...]
        The first-party source and a run that changes only a part of it, or none.
    """
    assert _answer(tmp_path, *parts) == "gap"


def test_a_language_without_a_tool_is_named(tmp_path: Path) -> None:
    """Go asks for a check, and beside a project table the result names what is left out.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    source = PYTHON | RUST | _hosted(MUTMUT)
    third = {"rank.go": "package demo\n\nconst Rank = 1\n"}
    assert _answer(tmp_path / "third", PYTHON, _hosted(MUTMUT), third) == "check"
    view = release_view(tmp_path / "table", source | PROJECT)
    assert evaluate_core_rows(view)["C05"] == "y"
    assert unjudged_languages(view, {"C05": "y"}) == {"C05": ("rust",)}
