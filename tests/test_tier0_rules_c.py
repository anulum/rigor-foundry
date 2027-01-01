# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 core rows over real committed repositories
"""Evaluate the 50 core rows over real committed repositories.

The cases for C08, C11 and C46-C48 are ported from the test suite of the
ecosystem's reviewed Tier 0 v2 checker; there they were written over hand-built
repository records, here every view is built by
:func:`rigor_foundry.tier0_view.build_view` from a repository committed with Git
and read through :func:`rigor_foundry.tier0_repository.read_committed_tree`.
Nothing is substituted. The file stays AGPL-3.0-or-later with the rows it holds.
"""

from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_core_languages import evaluate_core_rows
from rigor_foundry.tier0_repository import RepoKind, Tier0Snapshot, read_committed_tree
from rigor_foundry.tier0_rules_c import (
    C_ROWS,
    MISSING_DOCSTRING_CATEGORY,
    has_docstring_enforcement,
)
from rigor_foundry.tier0_view import Tier0View, build_view

PROJECT = '[project]\nname = "demo"\nrequires-python = ">=3.12"\n'
WORKFLOW = (
    "on: push\njobs:\n  test:\n    runs-on: ubuntu-24.04-arm\n    steps:\n"
    "      - run: cargo doc --no-deps\n"
    "      - run: python -m pytest --python 3.13t\n"
    "      - run: codecov upload; codspeed run\n"
    "      - run: python -m pytest --allow-prereleases 3.16\n"
    "      - run: pip install --upgrade-deps canary\n"
    "      - run: pytest --nbmake notebooks\n"
    "      - run: mutmut run && mutmut results\n"
    "      - run: cargo +nightly msrv check\n"
    "      - run: cosign sign-blob models/weights.safetensors\n"
)
CONFIG = (
    "hypothesis==6.1 atheris clusterfuzzlite mutmut doctest-modules griffe check\n"
    "import-linter lowest-direct pytest-randomly xenon --max-absolute B\n"
    "interrogate pint typeguard syrupy -Zsanitizer=address\n"
    "\tdeptry .\n\tvulture src\n\tpyright src\n"
    "loom cargo careful cargo hack cargo llvm-cov dvc cargo semver-checks\n"
    "cargo audit cargo deny miri kani\n"
    "clippy -D warnings cargo machete\n"
)
RUFF_OK = PROJECT + (
    '[tool.ruff.lint]\nselect = ["E", "F", "D"]\nignore = ["D105"]\n'
    '[tool.ruff.lint.pydocstyle]\nconvention = "numpy"\n'
)
COMPLETE = {
    "pyproject.toml": PROJECT
    + 'license = "AGPL-3.0-or-later"\nlicense-files = ["LICENSE"]\n'
    + '[tool.pytest.ini_options]\nfilterwarnings = ["error"]\n'
    + RUFF_OK.removeprefix(PROJECT),
    "Cargo.toml": '[package]\nname = "demo"\nrust-version = "1.80"\n[features]\nfast = []\n',
    "src/lib.rs": "#![forbid(unsafe_code)]\nuse std::sync::Mutex<u8>;\n",
    "src/demo/py.typed": "",
    "Makefile": CONFIG,
    ".github/workflows/ci.yml": WORKFLOW
    + "      - run: pydoclint src\n      - run: lake build --wfail\n",
    "README.md": "[![codecov](https://codecov.io/gh/x/y)](https://codecov.io)\n",
    "fuzz/target.py": "import atheris\n",
    "benchmarks/bench.py": "def bench() -> None: ...\n",
    "notebooks/tour.ipynb": "{}\n",
    "lean-toolchain": "leanprover/lean4:v4.0.0\n",
    "Axioms.lean": (
        "/-- info: 'a' does not depend on any axioms -/\n#guard_msgs in #print axioms a\n"
    ),
    "Dockerfile": "FROM scratch\n",
    "tests/test_machine.py": "from hypothesis.stateful import RuleBasedStateMachine\n",
    "docs/model_card.md": "# Model card\n",
    "pylock.toml": "lock-version = 1\n",
    "models/weights.safetensors": "weights\n",
    "src/demo/constants.py": "C = 299792458  # CODATA 2022\n",
    "benchmarks/results.json": '{"uncertainty": 0.1}\n',
}


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _step(command: str) -> str:
    """Return a workflow whose one job runs the command."""
    return f"on: push\njobs:\n  check:\n    steps:\n      - run: {command}\n"


def _view(root: Path, files: dict[str, str], snapshot: Tier0Snapshot | None = None) -> Tier0View:
    """Commit ``files`` into a new repository and return its view."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    committed = read_committed_tree(_runner(), root.name, repository.root, RepoKind.FLAGSHIP)
    return build_view(committed, snapshot or Tier0Snapshot())


def _row(view: Tier0View, row_id: str) -> str:
    """Return one core row's status."""
    return evaluate_core_rows(view)[row_id]


def test_a_complete_repository_satisfies_every_core_row(tmp_path: Path) -> None:
    """Every marker present in committed files yields ``y`` for all 50 rows, in profile order."""
    statuses = evaluate_core_rows(_view(tmp_path / "complete", COMPLETE))
    assert list(statuses) == [row_id for row_id, _rule in C_ROWS]
    assert list(statuses) == [f"C{index:02d}" for index in range(1, 51)]
    assert {row: status for row, status in statuses.items() if status != "y"} == {}


def test_core_rows_wait_for_a_project_or_source(tmp_path: Path) -> None:
    """Without a ``[project]`` table and without source every core row is ``pending``."""
    statuses = evaluate_core_rows(_view(tmp_path / "unprojected", {"README.md": "# x\n"}))
    assert set(statuses.values()) == {"pending"}


def test_an_empty_project_reports_gaps_checks_and_inapplicable_rows(tmp_path: Path) -> None:
    """A bare project shows each row's own absent status and applicability."""
    statuses = evaluate_core_rows(_view(tmp_path / "bare", {"pyproject.toml": PROJECT}))
    not_applicable = {"C04", "C12", "C13", "C14", "C15", "C17", "C30", "C35"}
    not_applicable |= {"C36", "C37", "C38", "C39", "C40", "C41", "C42", "C43", "C48", "C50"}
    checks = {"C16", "C31", "C32", "C34", "C44", "C45", "C49"}
    assert {row for row, status in statuses.items() if status == "n/a"} == not_applicable
    assert {row for row, status in statuses.items() if status == "check"} == checks
    assert {row for row, status in statuses.items() if status not in ("n/a", "check")} == {
        row for row, status in statuses.items() if status == "gap"
    }
    assert statuses["C17"] == "n/a"


def test_benchmarks_without_a_benchmark_service_are_the_owners_call(tmp_path: Path) -> None:
    """Benchmarks without CodSpeed or Bencher are ``owner``, not ``gap``."""
    files = {"pyproject.toml": PROJECT, "benchmarks/bench.py": "x = 1\n"}
    assert _row(_view(tmp_path / "bench", files), "C17") == "owner"


def test_licence_metadata_needs_both_expression_and_files(tmp_path: Path) -> None:
    """Ported: C46 reads ``license`` and ``license-files`` from the project."""
    both = PROJECT + 'license = "AGPL-3.0-or-later"\nlicense-files = ["LICENSE"]\n'
    only = PROJECT + 'license = "AGPL-3.0-or-later"\n'
    assert _row(_view(tmp_path / "both", {"pyproject.toml": both}), "C46") == "y"
    assert _row(_view(tmp_path / "only", {"pyproject.toml": only}), "C46") == "gap"


def test_a_tracked_pylock_is_matched(tmp_path: Path) -> None:
    """Ported: C47 matches a tracked ``pylock*.toml`` without dependency groups."""
    lock = {"pyproject.toml": PROJECT, "pylock.toml": "lock-version = 1\n"}
    assert _row(_view(tmp_path / "lock", lock), "C47") == "y"
    assert _row(_view(tmp_path / "none", {"pyproject.toml": PROJECT}), "C47") == "gap"


def test_a_file_name_is_not_read_together_with_the_next(tmp_path: Path) -> None:
    """A note called ``pylock`` before a manifest ending in ``.toml`` is no lock file."""
    note = {"pylock.txt": "why there is no lock\n", "pyproject.toml": PROJECT}
    assert _row(_view(tmp_path / "note", note), "C47") == "gap"


@pytest.mark.parametrize(
    ("files", "status"),
    [
        ({"tests/fixtures/sample.pt": "w\n"}, "check"),
        ({"models/weights.pkl": "w\n"}, "gap"),
        (
            {
                "models/weights.safetensors": "w\n",
                ".github/workflows/sign.yml": "run: cosign sign\n",
            },
            "y",
        ),
        ({"models/weights.safetensors": "w\n"}, "gap"),
        ({"README.md": "# x\n"}, "n/a"),
    ],
)
def test_trained_weights_separate_fixtures_unsafe_files_and_signed_safetensors(
    tmp_path: Path, files: dict[str, str], status: str
) -> None:
    """Ported: test fixtures are ``check``, unsafe weights ``gap``, signed safetensors ``y``."""
    assert _row(_view(tmp_path / "weights", {"pyproject.toml": PROJECT, **files}), "C48") == status


def test_trained_weights_wait_for_the_core_stage(tmp_path: Path) -> None:
    """C48 waits for a ``[project]`` table or source like every core row."""
    files = {"pyproject.toml": "[tool.ruff]\nline-length = 99\n", "models/w.pkl": "w\n"}
    assert _row(_view(tmp_path / "tool-only", files), "C48") == "pending"


@pytest.mark.parametrize(
    ("config", "command", "status"),
    [
        (PROJECT, "interrogate src", "gap"),
        (RUFF_OK, "interrogate src", "gap"),
        (RUFF_OK, "echo pydoclint src", "gap"),
        (RUFF_OK, "echo ok # pydoclint src", "gap"),
        (RUFF_OK, "pydoclint --version", "gap"),
        (RUFF_OK, "pydoclint src || true", "gap"),
        (RUFF_OK, "pydoclint src | tee log", "gap"),
        (RUFF_OK, r"pydoclint --exclude='\.git|tests' src", "y"),
        (RUFF_OK, r"pydoclint --exclude='\.git|tests' src | tee log", "gap"),
        (RUFF_OK, "python -m pydoclint src", "gap"),
        (RUFF_OK.replace('"D"', '"ALL"'), "uv run pydoclint src", "y"),
        (RUFF_OK.replace('"D"', f'"{MISSING_DOCSTRING_CATEGORY}"'), "pydoclint src", "gap"),
        (RUFF_OK.replace("numpy", "google"), "pydoclint src", "gap"),
        (RUFF_OK.replace("D105", "D10"), "pydoclint src", "gap"),
        (RUFF_OK.replace("D105", MISSING_DOCSTRING_CATEGORY), "pydoclint src", "gap"),
        (RUFF_OK.replace("D105", "D103"), "pydoclint src", "gap"),
        (RUFF_OK + '[tool.ruff.lint.per-file-ignores]\n"src/*"=["D"]', "pydoclint src", "gap"),
        (RUFF_OK + '[tool.ruff.lint.per-file-ignores]\n"tests/*"=["D"]', "pydoclint src", "y"),
        (RUFF_OK + '[tool.ruff.lint.per-file-ignores]\n"x"=1', "pydoclint src", "gap"),
        (RUFF_OK.replace("select =", "per-file-ignores ="), "pydoclint src", "gap"),
        (RUFF_OK.replace('["D105"]', "1"), "pydoclint src", "gap"),
        (PROJECT + "[tool\n", "pydoclint src", "gap"),
        (PROJECT + '[tool]\nruff = "x"', "pydoclint src", "gap"),
        (PROJECT + '[tool.ruff]\nlint = "x"', "pydoclint src", "gap"),
    ],
)
def test_docstring_enforcement_requires_both_gates(
    tmp_path: Path, config: str, command: str, status: str
) -> None:
    """Require NumPy Ruff D and a committed CI invocation for C23."""
    files = {
        "pyproject.toml": config,
        ".github/workflows/ci.yml": WORKFLOW + f"      - run: {command}\n",
    }
    assert _row(_view(tmp_path / "docstrings", files), "C23") == status


@pytest.mark.parametrize(
    ("script", "status"),
    [
        ('import subprocess\nsubprocess.run(["pydoclint", "src"], check=True)', "y"),
        (
            'import subprocess, sys\nsubprocess.check_call((sys.executable, "-m", "pydoclint", "src"))',
            "gap",
        ),
        (r'subprocess.run(["pydoclint", r"--exclude=\.git|tests", "src"], check=True)', "y"),
        ('subprocess.run(["bash", "-c", "pydoclint src || true"], check=True)', "gap"),
        (r'subprocess.run(["python", "-c", "import a\npydoclint src"], check=True)', "gap"),
        ('parts = text.split("pydoclint src")', "gap"),
        ('import subprocess\nsubprocess.run(["echo", "pydoclint"])', "gap"),
        ('import subprocess\nsubprocess.run("echo pydoclint")', "gap"),
        ('subprocess.run(["echo", "-m", "pydoclint", "src"])', "gap"),
        ('subprocess.run(["pydoclint", "--version"])', "gap"),
        ('print("pydoclint")', "gap"),
        ("invalid syntax", "gap"),
        ("import pydoclint\ndef (\n", "gap"),
    ],
)
def test_docstring_review_script_must_run_in_ci(tmp_path: Path, script: str, status: str) -> None:
    """Distinguish an invoked wrapper from an unused tool and comments."""
    files = {
        "pyproject.toml": RUFF_OK,
        "tools/unused.py": 'subprocess.run(["pydoclint", "src"])',
        "tools/gate.py": script,
        ".github/workflows/ci.yml": WORKFLOW + "      - run: python tools/gate.py\n",
    }
    assert _row(_view(tmp_path / "wrapper", files), "C23") == status


@pytest.mark.parametrize(
    ("recipe", "status"),
    [
        (".venv/bin/pydoclint tools tests", "y"),
        ("uv run pydoclint src", "y"),
        ("python tools/docstrings.py", "y"),
        (".venv/bin/pydoclint tools || true", "gap"),
        ("echo pydoclint tools", "gap"),
    ],
)
def test_docstring_enforcement_behind_a_gate_script(
    tmp_path: Path, recipe: str, status: str
) -> None:
    """CI may start a script whose table of checks makes the target that runs pydoclint."""
    files = {
        "pyproject.toml": RUFF_OK,
        "Makefile": f"ci:\n\tpython tools/preflight.py\nsignatures:\n\t{recipe}\nunused:\n\tpydoclint src\n",
        "tools/preflight.py": "from checks import CHECKS\n",
        "tools/checks.py": 'CHECKS = (("signatures", ("/usr/bin/make", "signatures"), 60),)\n',
        "tools/docstrings.py": 'import subprocess\nsubprocess.run(["pydoclint", "src"], check=True)\n',
        ".github/workflows/ci.yml": WORKFLOW + "      - run: make ci\n",
    }
    assert _row(_view(tmp_path / "behind", files), "C23") == status


@pytest.mark.parametrize(
    "code",
    [
        "import importlib\npydoclint = importlib.import_module(NAME)\n",
        "from checks import (\n    pydoclint as unused,\n)\n",
    ],
)
def test_a_name_in_a_script_of_ci_runs_nothing(tmp_path: Path, code: str) -> None:
    """A script that CI starts and that binds the module to a name has not run the tool."""
    files = {
        "pyproject.toml": RUFF_OK,
        "tools/gate.py": code,
        ".github/workflows/ci.yml": WORKFLOW + "      - run: python tools/gate.py\n",
    }
    assert _row(_view(tmp_path / "bound", files), "C23") == "gap"


@pytest.mark.parametrize(
    ("command", "files", "status"),
    [
        ("python tools/all.py", {"tools/all.py": "from gate import run\nrun()\n"}, "y"),
        (
            "python tools/all.py",
            {"tools/all.py": 'import subprocess\nsubprocess.run(["python3", "tools/gate.py"])\n'},
            "y",
        ),
        ("bash tools/all.sh", {"tools/all.sh": "python tools/gate.py\n"}, "y"),
        ("shellcheck tools/all.sh", {"tools/all.sh": "python tools/gate.py\n"}, "gap"),
        ("mypy tools/all.py", {"tools/all.py": "from gate import run\nrun()\n"}, "gap"),
        ("cat tools/all.py", {"tools/all.py": 'RUN = ("/usr/bin/make", "hard")\n'}, "gap"),
        (".venv/bin/check", {"bin/check": "#!/bin/sh\npython tools/gate.py\n"}, "gap"),
        ("make hard", {}, "y"),
        ("make soft", {}, "gap"),
        ("make behind", {}, "gap"),
        ("make hard || true", {}, "gap"),
        ("python tools/all.py", {"tools/all.py": 'os.system("make hard || true")\n'}, "gap"),
    ],
)
@pytest.mark.parametrize("row", ["C08", "C23"])
def test_a_gate_counts_when_something_that_ci_starts_starts_it(
    tmp_path: Path, command: str, files: dict[str, str], status: str, row: str
) -> None:
    """A script that a job only reads starts nothing, and neither does a call that may fail."""
    makefile = (
        "hard:\n\tpython tools/gate.py\nsoft:\n\t-python tools/gate.py\n"
        "behind:\n\t$(MAKE) hard || true\n"
    )
    gate = f'{REAL_SCRIPT}import subprocess\nsubprocess.run(["pydoclint", "src"])\n'
    repository = {
        "pyproject.toml": RUFF_OK,
        "Makefile": makefile,
        "tools/gate.py": gate,
        ".github/workflows/ci.yml": _step(command),
        **files,
    }
    assert _row(_view(tmp_path / "chain", repository), row) == status


@pytest.mark.parametrize(
    "fields",
    [
        "    continue-on-error: true\n    steps:\n      - run: python tools/gate.py\n",
        "    if: false\n    steps:\n      - run: python tools/gate.py\n",
        "    steps:\n      - run: python tools/gate.py\n        continue-on-error: true\n",
        "    steps:\n      - run: python tools/gate.py || true\n",
    ],
)
@pytest.mark.parametrize("row", ["C08", "C23"])
def test_a_gate_whose_failure_ends_nothing_counts_for_nothing(
    tmp_path: Path, fields: str, row: str
) -> None:
    """The same gate meets the row as soon as its failure ends the job."""
    files = {
        "pyproject.toml": RUFF_OK,
        "tools/gate.py": f'{REAL_SCRIPT}import subprocess\nsubprocess.run(["pydoclint", "src"])\n',
        ".github/workflows/ci.yml": f"on: push\njobs:\n  soft:\n{fields}",
    }
    assert _row(_view(tmp_path / "soft", files), row) == "gap"
    files[".github/workflows/hard.yml"] = _step("python tools/gate.py")
    assert _row(_view(tmp_path / "hard", files), row) == "y"


REAL_SCRIPT = "import griffe\ndef run():\n    return list(griffe.find_breaking_changes(a, b))\n"
ALIAS_SCRIPT = "import griffe as g\ndef run():\n    return list(g.find_breaking_changes(a, b))\n"
FROM_SCRIPT = "from griffe import find_breaking_changes\ndef run():\n    return find_breaking_changes(a, b)\n"


@pytest.mark.parametrize(
    ("files", "status"),
    [
        (
            {
                ".github/workflows/ci.yml": _step(
                    "python tools/check_api_breaks.py --base HEAD~1"
                ),
                "tools/check_api_breaks.py": REAL_SCRIPT,
            },
            "y",
        ),
        (
            {
                ".github/workflows/ci.yml": (
                    "on: push\njobs:\n  check:\n    steps:\n      - run: |\n"
                    "          if true; then base=HEAD^; fi\n"
                    '          python3 -B scripts/api_diff.py --base "$base"\n'
                ),
                "scripts/api_diff.py": ALIAS_SCRIPT,
            },
            "y",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python3 scripts/api_diff.py"),
                "scripts/api_diff.py": FROM_SCRIPT,
            },
            "y",
        ),
        (
            {
                ".github/workflows/ci.yml": (
                    'on:\n  push:\n    paths:\n      - "tools/check_api_breaks.py"\n'
                    "jobs:\n  t:\n    steps:\n      - run: pytest -q\n"
                ),
                "tools/check_api_breaks.py": REAL_SCRIPT,
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("cat tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": REAL_SCRIPT,
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("echo python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": REAL_SCRIPT,
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step(
                    'python -c "print(1)" tools/check_api_breaks.py'
                ),
                "tools/check_api_breaks.py": REAL_SCRIPT,
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": 'import griffe\n"""Would call find_breaking_changes one day."""\n',
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": "from griffe import find_breaking_changes\n",
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": "import griffe\ngriffe.find_breaking_changes(\n",
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": "import os\nos.getcwd()\n",
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": "import other\nother.find_breaking_changes(a, b)\n",
            },
            "gap",
        ),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/check_api_breaks.py"),
                "tools/check_api_breaks.py": (
                    "from os import path\nfrom griffe import load, find_breaking_changes as diff\n"
                    "def run():\n    return diff(load(path), load(path))\n"
                ),
            },
            "y",
        ),
        ({"tools/check_api_breaks.py": REAL_SCRIPT}, "gap"),
        ({".github/workflows/ci.yml": _step("python tools/check.py")}, "gap"),
        (
            {
                ".github/workflows/ci.yml": _step("python tools/nested/check.py"),
                "tools/nested/check.py": REAL_SCRIPT,
            },
            "gap",
        ),
    ],
)
def test_api_break_gate_accepts_a_ci_python_tool_calling_griffe_and_rejects_decoys(
    tmp_path: Path, files: dict[str, str], status: str
) -> None:
    """Ported: a CI ``run:`` Python invocation of a tool that really calls ``find_breaking_changes``."""
    assert _row(_view(tmp_path / "api", {"pyproject.toml": PROJECT, **files}), "C08") == status


def test_api_break_gate_on_a_rust_project_also_needs_semver_checks(tmp_path: Path) -> None:
    """A crate's public API needs ``cargo semver-checks`` beside the Python gate."""
    files = {
        "pyproject.toml": PROJECT,
        "Cargo.toml": '[package]\nname = "x"\n',
        "src/lib.rs": "pub fn x() {}\n",
        "Makefile": "griffe check\n",
    }
    assert _row(_view(tmp_path / "crate", files), "C08") == "gap"
    unpublished = files | {"Cargo.toml": files["Cargo.toml"] + "publish = false\n"}
    assert _row(_view(tmp_path / "crate-unpublished", unpublished), "C08") == "y"
    files["Makefile"] += "cargo semver-checks\n"
    assert _row(_view(tmp_path / "crate-checked", files), "C08") == "y"


@pytest.mark.parametrize("lean_file", ["lean-toolchain", "proofs/lakefile.lean", "lakefile.toml"])
def test_lean_is_required_whatever_the_kind(tmp_path: Path, lean_file: str) -> None:
    """Without a Lean project the row is ``gap``, and so it is when no job builds the proofs.

    The reviewed checker took the file of the project for its proofs.
    """
    assert _row(_view(tmp_path / "bare", {"pyproject.toml": PROJECT}), "C11") == "gap"
    files = {"pyproject.toml": PROJECT, lean_file: "x\n"}
    assert _row(_view(tmp_path / "unbuilt", files), "C11") == "gap"
    files[".github/workflows/proofs.yml"] = (
        "on: push\njobs:\n  lean:\n    steps:\n      - run: lake build --wfail\n"
    )
    assert _row(_view(tmp_path / "built", files), "C11") == "check"
    files["A.lean"] = COMPLETE["Axioms.lean"]
    assert _row(_view(tmp_path / "proved", files), "C11") == "y"


def test_docstring_enforcement_reads_nothing_without_a_pyproject(tmp_path: Path) -> None:
    """Without ``pyproject.toml`` there is no docstring enforcement to read."""
    assert has_docstring_enforcement(_view(tmp_path / "plain", {"README.md": "# x\n"})) is False


VISITOR_GATE = """
from importlib import import_module
BUDGET = "tools/docstring_budget.toml"

def measure(tree):
    checker = import_module("pydoclint.visitor").Visitor
    visitor = checker()
    visitor.visit(tree)
    return visitor.violations
"""
CEILINGS = "[ceilings]\nDOC101 = 2\n"
FINDINGS = '[findings."src/a.py"]\n"Shape.scale" = ["DOC101", "DOC103"]\n'


@pytest.mark.parametrize(
    ("command", "source", "budget", "status"),
    [
        ("python -m tools.budget", VISITOR_GATE, CEILINGS, "y"),
        ("python -m tools.check_docstring_budget", VISITOR_GATE, CEILINGS, "y"),
        ("python -m tools.budget", VISITOR_GATE, "[ceilings]", "y"),
        ("python -m tools.budget", VISITOR_GATE, FINDINGS, "y"),
        ("python -m tools.budget", VISITOR_GATE, "[findings]", "y"),
        ('python -m tools.budget --base "$BASE"', VISITOR_GATE, FINDINGS, "y"),
        ("python -m tools.budget --base=HEAD~1  # compare", VISITOR_GATE, FINDINGS, "y"),
        ("python -m tools.budget --base x --help", VISITOR_GATE, FINDINGS, "gap"),
        ("python -m tools.budget --write docstrings.json", VISITOR_GATE, FINDINGS, "gap"),
        ("python -m tools.budget --base x || true", VISITOR_GATE, FINDINGS, "gap"),
        ("python -m tools.budget --help", VISITOR_GATE, CEILINGS, "gap"),
        ("python -m tools.budget_more", VISITOR_GATE, CEILINGS, "gap"),
        ("python -m tools.budget || true", VISITOR_GATE, CEILINGS, "gap"),
        (
            "python -m tools.budget",
            VISITOR_GATE.replace("visitor.visit(", "other.visit("),
            CEILINGS,
            "gap",
        ),
        (
            "python -m tools.budget",
            VISITOR_GATE.replace("visitor.violations", "[]"),
            CEILINGS,
            "gap",
        ),
        (
            "python -m tools.budget",
            VISITOR_GATE.replace("pydoclint.visitor", "other"),
            CEILINGS,
            "gap",
        ),
        ("python -m tools.budget", VISITOR_GATE, None, "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[ceilings", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[ceilings]\nDOC101 = true", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[ceilings]\nDOC101 = -1", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[ceilings]\nD101 = 1", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "ceilings = 1", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "findings = 1", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[findings]\nadd = 1", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[findings.a]\nadd = 1", "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[findings.a]\nadd = [1]", "gap"),
        ("python -m tools.budget", VISITOR_GATE, '[findings.a]\nadd = ["D101"]', "gap"),
        ("python -m tools.budget", VISITOR_GATE, "[limits]\nDOC101 = 1", "gap"),
    ],
)
def test_docstring_visitor_in_committed_ci(
    tmp_path: Path, command: str, source: str, budget: str | None, status: str
) -> None:
    """Require an invoked visitor collecting its own findings and a valid budget."""
    files = {
        "pyproject.toml": RUFF_OK,
        "tools/budget.py": source,
        "tools/check_docstring_budget.py": source,
        ".github/workflows/ci.yml": WORKFLOW + f"      - run: {command}\n",
    }
    if budget is not None:
        files["tools/docstring_budget.toml"] = budget
    assert _row(_view(tmp_path / "visitor", files), "C23") == status
