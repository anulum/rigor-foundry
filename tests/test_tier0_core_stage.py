# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the audit's core stage
"""Start the core rows from source code in real repositories committed with Git."""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_core_languages import evaluate_core_rows, unjudged_languages
from rigor_foundry.tier0_repository import (
    RepoKind,
    RepositoryError,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_rules_c import C_ROWS
from rigor_foundry.tier0_source import CoreStage, CoreStart
from rigor_foundry.tier0_view import Tier0View, build_view
from rigor_foundry.workflow_yaml import MAX_WORKFLOW_BYTES

PROJECT = '[project]\nname = "demo"\nrequires-python = ">=3.12"\n'
BUILT = '[build-system]\nrequires = ["setuptools"]\n'
"""What declares a package without a project table."""

PYTHON = {"src/demo/rank.py": "RANK = 1\n"}
RUST = {"src/lib.rs": "pub const RANK: u8 = 1;\n", "Cargo.toml": '[package]\nname = "demo"\n'}
SHELL = {"tools/rank.sh": "#!/bin/sh\necho 1\n"}
OTHERS = {
    "c": {"native/rank.c": "int rank(void) { return 1; }\n"},
    "go": {"rank.go": "package demo\n\nconst Rank = 1\n"},
    "javascript": {"web/rank.js": "export const rank = 1;\n"},
    "julia": {"src/Demo.jl": "module Demo\nend\n"},
    "lean": {"Rank.lean": "theorem rank : 1 = 1 := rfl\n"},
    "mojo": {"src/rank.mojo": "fn rank() -> Int:\n    return 1\n"},
    "shell": SHELL,
    "systemverilog": {"rtl/rank.sv": "module rank; endmodule\n"},
    "typescript": {"web/rank.ts": "export const rank = 1;\n"},
    "verilog": {"rtl/rank.v": "module rank; endmodule\n"},
}
"""One repository for each language whose code none of the language markers knows."""

# The table that was reviewed for this stage, written out here on purpose: a row that
# moves to another group in the code must fail a test.
PYTHON_PRACTICES = {"C15", "C25", "C27", "C33"}
PYTHON_MARKERS = {
    *("C07", "C18", "C19", "C20", "C21", "C22"),
    *("C23", "C24", "C29", "C31", "C32", "C34"),
}
BOTH_MARKERS = {"C02", "C05", "C08"}

MARKERS = (
    "pip install hypothesis mutmut doctest-modules griffe check import-linter\n"
    "lowest-direct pytest-randomly xenon --max-absolute B pint syrupy\n"
    "\tdeptry .\n\tvulture src\n"
)
MARKED = {
    "Makefile": MARKERS,
    "tests/test_rank.py": "from hypothesis.stateful import RuleBasedStateMachine\n",
}
"""Every Python marker at once, in files that are not first-party source."""

PENDING_ALL = dict.fromkeys((row_id for row_id, _rule in C_ROWS), "pending")


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _view(root: Path, *parts: dict[str, str]) -> Tier0View:
    """Commit the files into a new repository and return what the rules read.

    Parameters
    ----------
    root : Path
        The new repository's directory.
    *parts : dict[str, str]
        Relative paths with their text; a later part wins.

    Returns
    -------
    Tier0View
        The view of the committed tree.
    """
    repository = GitRepository.create(root)
    for part in parts:
        for relative, text in part.items():
            repository.write_text(relative, text)
    repository.commit()
    committed = read_committed_tree(_runner(), root.name, repository.root, RepoKind.MEMBER)
    return build_view(committed, Tier0Snapshot())


def _rows(root: Path, *parts: dict[str, str]) -> dict[str, str]:
    """Commit the files into a new repository and return its core rows.

    Parameters
    ----------
    root : Path
        The new repository's directory.
    *parts : dict[str, str]
        Relative paths with their text; a later part wins.

    Returns
    -------
    dict[str, str]
        Row id to status.
    """
    return evaluate_core_rows(_view(root, *parts))


@pytest.mark.parametrize(
    ("parts", "stage"),
    [
        (({"README.md": "# Demo\n"},), CoreStage(None, ())),
        ((SHELL, PYTHON), CoreStage(CoreStart.SOURCE, ("python", "shell"))),
        (({"pyproject.toml": PROJECT},), CoreStage(CoreStart.PROJECT_TABLE, ())),
        (
            ({"pyproject.toml": PROJECT}, RUST, PYTHON),
            CoreStage(CoreStart.PROJECT_TABLE, ("python", "rust")),
        ),
    ],
    ids=["nothing", "source", "table", "table-and-source"],
)
def test_the_view_names_what_started_the_stage(
    tmp_path: Path, parts: tuple[dict[str, str], ...], stage: CoreStage
) -> None:
    """The packaging table comes before the source, and every language is named.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    parts : tuple[dict[str, str], ...]
        The files of the repository.
    stage : CoreStage
        What started the stage, and the languages.
    """
    view = _view(tmp_path / "repository", *parts)
    assert view.core_stage == stage
    assert view.implemented is (stage.started_by is not None)


@pytest.mark.parametrize("language", sorted(OTHERS))
def test_source_in_any_language_starts_the_stage(tmp_path: Path, language: str) -> None:
    """No row waits, no Python practice applies, and no Python or Rust marker answers.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    language : str
        The only source language.
    """
    rows = _rows(tmp_path / "repository", MARKED, OTHERS[language])
    assert "pending" not in rows.values()
    assert {rows[row] for row in PYTHON_PRACTICES} == {"n/a"}
    assert {rows[row] for row in PYTHON_MARKERS | BOTH_MARKERS} == {"check"}
    others = {
        row: rows[row] for row in rows.keys() - PYTHON_PRACTICES - PYTHON_MARKERS - BOTH_MARKERS
    }
    assert others == {
        **dict.fromkeys(("C03", "C06", "C09", "C10", "C11", "C26", "C28"), "gap"),
        **dict.fromkeys(("C16", "C44", "C45", "C49"), "check"),
        **dict.fromkeys(("C04", "C12", "C13", "C14", "C17", "C30", "C35", "C36", "C37"), "n/a"),
        **dict.fromkeys(("C38", "C39", "C40", "C41", "C42", "C43", "C46", "C47"), "n/a"),
        **dict.fromkeys(("C01", "C48", "C50"), "n/a"),
    }


@pytest.mark.parametrize(
    "files",
    [
        {"LICENSE": "Terms\n", ".github/workflows/ci.yml": "on: push\n"},
        {"docs/conf.py": "project = 'demo'\n", "docs/index.md": "# Demo\n"},
        {"tests/test_layout.py": "def test_layout() -> None: ...\n"},
        {"src/demo/__init__.py": '"""Demo."""\n'},
        {"vendor/rank.go": "package rank\n\nconst Rank = 1\n"},
        {"api/rank.pb.go": "package api\n\nconst Rank = 1\n"},
        {"src/rank.ts": "// @generated\nexport const rank = 1;\n"},
        {"pyproject.toml": "[tool.ruff]\nline-length = 100\n", "Makefile": MARKERS},
    ],
    ids=["licence", "docs", "tests", "marker", "vendored", "named", "claimed", "tools"],
)
def test_a_scaffold_stays_pending(tmp_path: Path, files: dict[str, str]) -> None:
    """Files that are not first-party source start nothing, although some are code.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        The scaffold.
    """
    assert _rows(tmp_path / "repository", files) == PENDING_ALL


def test_python_source_is_judged_by_every_python_marker(tmp_path: Path) -> None:
    """Python code without a project table gets the answers a project gets.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    package = {"pyproject.toml": BUILT}
    bare = _rows(tmp_path / "bare", PYTHON, package)
    judged = PYTHON_MARKERS | BOTH_MARKERS | PYTHON_PRACTICES
    checked = {"C31", "C32", "C34"}
    assert {row for row in judged if bare[row] == "check"} == checked
    assert {row for row in judged if bare[row] == "gap"} == judged - checked - {"C15"}
    assert bare["C15"] == "n/a"
    marked = _rows(tmp_path / "marked", PYTHON, package, MARKED, SHELL)
    changed = {row for row in marked if marked[row] != bare[row]}
    assert changed == {
        *("C02", "C05", "C07", "C08", "C18", "C19", "C20"),
        *("C21", "C22", "C24", "C31", "C32", "C34"),
    }
    assert {marked[row] for row in changed} == {"y"}


def test_python_beside_another_language_keeps_only_its_own_practices(tmp_path: Path) -> None:
    """A marker that knows Python cannot answer for TypeScript, but a Python practice can.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    rows = _rows(
        tmp_path / "repository",
        PYTHON,
        OTHERS["typescript"],
        {"Makefile": MARKERS + "\tpyright\n"},
    )
    assert {rows[row] for row in PYTHON_MARKERS | BOTH_MARKERS} == {"check"}
    assert (rows["C25"], rows["C27"], rows["C33"], rows["C15"]) == ("y", "gap", "gap", "n/a")


@pytest.mark.parametrize(
    ("row", "python", "rust"),
    [
        ("C02", "pip install hypothesis", "proptest"),
        ("C05", "mutmut", "cargo mutants"),
        ("C08", "griffe check", "cargo semver-checks"),
    ],
)
def test_python_and_rust_each_need_their_own_marker(
    tmp_path: Path, row: str, python: str, rust: str
) -> None:
    """One language's tool never closes the row for the other language.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    row : str
        The core row.
    python : str
        Python's tool.
    rust : str
        Rust's tool.
    """

    def status(name: str, tools: str, *source: dict[str, str]) -> str:
        package = {"pyproject.toml": BUILT} if PYTHON in source else {}
        return _rows(tmp_path / name, *source, package, {"Makefile": f"{tools}\n"})[row]

    assert status("python", python, PYTHON) == "y"
    assert status("python-other", rust, PYTHON) == "gap"
    assert status("rust", rust, RUST) == "y"
    assert status("rust-other", python, RUST) == "gap"
    assert status("both", f"{python} {rust}", PYTHON, RUST) == "y"
    assert status("both-python", python, PYTHON, RUST) == "gap"
    assert status("both-rust", rust, PYTHON, RUST) == "gap"
    assert status("third", f"{python} {rust}", PYTHON, RUST, OTHERS["go"]) == "check"


@pytest.mark.parametrize(
    "tool",
    [
        ".github/workflows/mutation.yml",
        "scripts/mutation.sh",
        "tools/guard_mutation.py",
        "tools/diff_mutant_gate.py",
    ],
)
@pytest.mark.parametrize("source", [PYTHON, RUST], ids=["python", "rust"])
def test_an_own_mutation_tool_answers_for_either_language(
    tmp_path: Path, source: dict[str, str], tool: str
) -> None:
    """A repository's own mutation run closes C05 for its Python and for its Rust code.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    source : dict[str, str]
        The first-party source, in one language.
    tool : str
        The path of the repository's mutation tool or workflow.
    """
    assert _rows(tmp_path / "repository", source, {tool: "# A run\n"})["C05"] == "y"


@pytest.mark.parametrize("source", [PYTHON, RUST], ids=["python", "rust"])
def test_test_files_named_after_a_mutation_ask_for_a_check(
    tmp_path: Path, source: dict[str, str]
) -> None:
    """Such a test may cover a mutation of data, so C05 is neither open nor closed.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    source : dict[str, str]
        The first-party source, in one language.
    """
    named = {"tests/test_mutation_guard.py": "CASES = 1\n"}
    assert _rows(tmp_path / "repository", source, named)["C05"] == "check"


@pytest.mark.parametrize(
    ("files", "status"),
    [
        ({}, "n/a"),
        ({"setup.cfg": "[flake8]\nmax-line-length = 99\n"}, "n/a"),
        ({"pyproject.toml": "[tool.ruff]\nline-length = 99\n"}, "check"),
        ({"pyproject.toml": '[tool.demo]\nnote = "a [build-system] table"\n'}, "check"),
        ({"pyproject.toml": "[tool.ruff]\n", "native/setup.py": "SETUP = 1\n"}, "check"),
        ({"pyproject.toml": "[build-system]\nrequires = []\n"}, "gap"),
        ({"pyproject.toml": "[tool.ruff]\n", "setup.py": "SETUP = 1\n"}, "gap"),
        ({"setup.cfg": "[metadata]\nname = demo\n"}, "gap"),
        ({"pyproject.toml": PROJECT}, "gap"),
    ],
    ids=["none", "flake8", "tools", "text", "nested", "build", "script", "metadata", "project"],
)
def test_the_package_rows_need_a_package(
    tmp_path: Path, files: dict[str, str], status: str
) -> None:
    """Types, licence metadata and the exported lock are open work only where a package is built.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        The packaging and configuration files beside the Python source.
    status : str
        The status of the three rows.
    """
    for name, other in (("python", {}), ("mixed", OTHERS["go"])):
        rows = _rows(tmp_path / name, PYTHON, other, files)
        assert (rows["C01"], rows["C46"], rows["C47"]) == (status, status, status)


def test_rust_source_is_judged_by_the_cargo_rows(tmp_path: Path) -> None:
    """The rows for Rust crates apply, and the rows whose marker knows Python do not answer.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    rows = _rows(tmp_path / "repository", RUST)
    cargo = {"C12", "C13", "C14", "C35", "C37", "C39", "C40", "C41", "C42", "C43"}
    assert {rows[row] for row in cargo} == {"gap"}
    assert {rows[row] for row in PYTHON_MARKERS} == {"check"}
    assert {rows[row] for row in PYTHON_PRACTICES} == {"n/a"}


@pytest.mark.parametrize("marked", [False, True], ids=["bare", "marked"])
def test_a_project_keeps_every_cell_whatever_else_it_holds(tmp_path: Path, marked: bool) -> None:
    """Code in further languages changes no core row of a repository with a project table.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    marked : bool
        Whether the repository names the Python tools.
    """
    project = {"pyproject.toml": PROJECT, "Makefile": MARKERS if marked else ""}
    alone = _rows(tmp_path / "alone", project)
    assert _rows(tmp_path / "mixed", project, PYTHON, *OTHERS.values()) == alone
    assert alone["C02"] == ("y" if marked else "gap")


def _left_out(root: Path, *parts: dict[str, str]) -> dict[str, tuple[str, ...]]:
    """Commit the files into a new repository and return the languages its rows leave out."""
    view = _view(root, *parts)
    return {**unjudged_languages(view, evaluate_core_rows(view))}


def test_a_project_names_the_languages_that_its_rows_leave_out(tmp_path: Path) -> None:
    """A row that Python's tool meets says that nobody judged the Rust and Lean source.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    project = {"pyproject.toml": PROJECT}
    assert _left_out(tmp_path / "python", project, PYTHON, SHELL, MARKED) == {}
    assert _left_out(tmp_path / "go", project, PYTHON, OTHERS["go"]) == dict.fromkeys(
        PYTHON_MARKERS | BOTH_MARKERS, ("go",)
    )
    # Rust is known to C02, C05 and C08. The first two are met here by Python's tools
    # alone, and the third stays open for want of Rust's tool, which is its answer.
    mixed = _left_out(tmp_path / "mixed", project, PYTHON, RUST, OTHERS["go"], MARKED)
    assert mixed == {
        **dict.fromkeys(PYTHON_MARKERS | {"C02", "C05"}, ("go", "rust")),
        "C08": ("go",),
    }
    assert list(mixed) == sorted(mixed)


def test_a_row_that_both_tools_meet_leaves_no_language_out(tmp_path: Path) -> None:
    """Python's and Rust's own parts of a marker together judge the whole repository.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    tools = {"Makefile": "pip install hypothesis\nproptest\nmutmut\ncargo mutants\n"}
    for name, project in (("table", {"pyproject.toml": PROJECT}), ("source", {})):
        found = _left_out(tmp_path / name, project, PYTHON, RUST, tools)
        assert found == dict.fromkeys(PYTHON_MARKERS, ("rust",))


def test_a_check_for_an_unknown_language_names_it(tmp_path: Path) -> None:
    """Without the table the same languages are the reason for ``check``.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    assert _left_out(tmp_path / "go", MARKED, OTHERS["go"]) == dict.fromkeys(
        PYTHON_MARKERS | BOTH_MARKERS, ("go",)
    )
    assert _left_out(tmp_path / "shell", SHELL) == dict.fromkeys(
        PYTHON_MARKERS | BOTH_MARKERS, ("shell",)
    )
    assert _left_out(tmp_path / "rust", RUST) == dict.fromkeys(PYTHON_MARKERS, ("rust",))
    assert _left_out(tmp_path / "scaffold", {"README.md": "# Demo\n"}) == {}


def test_a_row_without_an_answer_leaves_no_language_out(tmp_path: Path) -> None:
    """A row that a decision takes out is not asked of any language.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    view = _view(tmp_path / "repository", {"pyproject.toml": PROJECT}, PYTHON, RUST)
    rows = {"C07": "n/a", "C18": "pending", "C19": "gap", "F01": "y"}
    assert unjudged_languages(view, rows) == {"C19": ("rust",)}


def test_released_weights_are_judged_once_source_started_the_stage(tmp_path: Path) -> None:
    """The weights row follows the stage and no longer the project table alone.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    weights = {"models/rank.pkl": "weights\n"}
    assert _rows(tmp_path / "scaffold", weights)["C48"] == "pending"
    assert _rows(tmp_path / "started", weights, PYTHON)["C48"] == "gap"
    assert _rows(tmp_path / "without", PYTHON)["C48"] == "n/a"


COMPOSITE = """\
name: rank
runs:
  using: composite
  steps:
    - uses: ./prepare
    - shell: bash
      run: |
        # Return the position.
        echo 1
"""


def test_composite_action_starts_the_same_stage_as_its_script(tmp_path: Path) -> None:
    """Compare all core rows with the same command stored in a shell script.

    Parameters
    ----------
    tmp_path : Path
        Holds the repositories.
    """
    action = _view(tmp_path / "action", {"action.yml": COMPOSITE})
    standalone = _view(tmp_path / "standalone", SHELL)
    assert action.core_stage == standalone.core_stage == CoreStage(CoreStart.SOURCE, ("shell",))
    rows = evaluate_core_rows(action)
    assert rows == evaluate_core_rows(standalone)
    assert rows.keys() == PENDING_ALL.keys() and "pending" not in rows.values()


def test_composite_steps_count_only_their_committed_programs(tmp_path: Path) -> None:
    """Read the committed scripts, including a custom shell and a second language.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    combined = """\
runs:
  using: 'composite'
  steps:
    - shell: bash -eo pipefail {0}
      run: echo 1
    - {shell: python, run: 'print(1)'}
"""
    view = _view(tmp_path / "repository", {"tools/rank/action.yaml": combined})
    (view.committed.path / "tools/rank/action.yaml").write_text("runs: {}\n", encoding="utf-8")
    assert view.core_stage == CoreStage(CoreStart.SOURCE, ("python", "shell"))


def test_composite_step_needs_a_script_and_a_recognised_interpreter(tmp_path: Path) -> None:
    """A non-script step must neither create a source language nor hide a later script.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    steps = """\
runs:
  using: composite
  steps:
    - uses: ./prepare
    - {shell: python, run: '# No program'}
    - {shell: python, run: [print]}
    - {shell: runner, run: python}
    - {shell: sh, run: 'echo 1'}
"""
    view = _view(tmp_path / "repository", {"action.yaml": steps})
    assert view.core_stage == CoreStage(CoreStart.SOURCE, ("shell",))


@pytest.mark.parametrize(
    ("shell", "languages"),
    [
        ("sh", ("shell",)),
        ("Bash", ("shell",)),
        ("python", ("python",)),
        ("/usr/bin/bash -e {0}", ("shell",)),
        ("python3.14 -I {0}", ("python",)),
        ("uv run python {0}", ("python",)),
        ("env bash -c 'python3 {0}'", ("python",)),
        ("nix develop --command bash -e {0} --quiet", ("shell",)),
        ("python3", ()),
        ("/usr/bin/bash", ()),
        ("bash -e", ()),
        ("pwsh", ()),
        ("perl {0}", ()),
        ("{0}", ()),
    ],
)
def test_the_shell_of_a_step_is_read_as_the_runner_reads_it(
    tmp_path: Path, shell: str, languages: tuple[str, ...]
) -> None:
    """The runner refuses a command without a place for the script, so it holds no program.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    shell : str
        The shell of the only step.
    languages : tuple[str, ...]
        The languages of the source.
    """
    action = COMPOSITE.replace("shell: bash", f'shell: "{shell}"')
    stage = _view(tmp_path / "repository", {"action.yml": action}).core_stage
    assert stage.languages == languages


def test_configuration_and_excluded_actions_leave_the_scaffold_pending(tmp_path: Path) -> None:
    """Keep setup, examples, generated actions and declarative wrappers out of source.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    files: dict[str, str] = dict.fromkeys(
        (
            "setup.yml",
            "redaction.yml",
            ".github/actions/rank/action.yml",
            ".github/workflows/action.yaml",
            "docs/rank/action.yml",
            "tests/action.yml",
            "vendor/action.yml",
        ),
        COMPOSITE,
    )
    files.update(
        {
            "generated/action.yml": "# @generated\n" + COMPOSITE,
            "wrong/action.yml": COMPOSITE.replace("composite", "node24"),
            "jobs/action.yml": "jobs: {test: {steps: [{shell: bash, run: rank}]}}\n",
            "broken/action.yml": "runs: [",
            "shell/action.yml": COMPOSITE.replace("echo 1", "# Nothing yet"),
            "empty/action.yml": "runs: {using: composite, steps: []}\n",
            "unknown/action.yml": COMPOSITE.replace("shell: bash", "shell: runner"),
            "nonliteral/action.yml": COMPOSITE.replace("shell: bash", "shell: [sh]"),
            "duplicate/action.yml": COMPOSITE.replace(
                "shell: bash", "shell: sh\n      shell: bash"
            ),
            "invalid/action.yml": COMPOSITE.replace("shell: bash", "shell: bash -e"),
            "uses/action.yml": COMPOSITE.replace("shell: bash", "uses: ./task\n      shell: sh"),
            "unset/action.yml": COMPOSITE.replace("shell: bash", "shell: ''"),
            "wrapper/action.yml": "runs: {using: composite, steps: [{uses: ./rank}]}\n",
            "description/action.yml": "description: 'shell: bash, run: echo 1'\n",
        }
    )
    assert _view(tmp_path / "repository", files).core_stage == CoreStage(None, ())


def test_composite_link_cannot_supply_a_script(tmp_path: Path) -> None:
    """Neither the file behind a link nor the text of its target starts the core stage.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    repository = GitRepository.create(tmp_path / "repository")
    repository.write_text("docs/example.yml", COMPOSITE)
    repository.symlink("action.yml", "docs/example.yml")
    program = "runs: {using: composite, steps: [{shell: bash, run: echo 1}]}"
    repository.symlink("rank/action.yml", program)
    repository.commit()
    committed = read_committed_tree(_runner(), "demo", repository.root, RepoKind.MEMBER)
    assert build_view(committed, Tier0Snapshot()).core_stage == CoreStage(None, ())


def test_oversized_action_cannot_be_reported_as_an_empty_scaffold(tmp_path: Path) -> None:
    """Expose the parser limit when the action is too large to classify.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    view = _view(tmp_path / "repository", {"action.yml": COMPOSITE + "#" * MAX_WORKFLOW_BYTES})
    with pytest.raises(RepositoryError, match=r"cannot assess 'action.yml': yaml-byte-limit"):
        evaluate_core_rows(view)


def test_custom_python_interpreter_keeps_its_language_with_another_file(tmp_path: Path) -> None:
    """A committed action can add a language to a repository with other code.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    program = COMPOSITE.replace("shell: bash", "shell: python3 -u {0}").replace(
        "echo 1", "print(1)"
    )
    view = _view(tmp_path / "repository", SHELL, {"action.yml": program})
    assert view.core_stage == CoreStage(CoreStart.SOURCE, ("python", "shell"))
