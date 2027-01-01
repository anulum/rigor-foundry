# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — audit markers against words that only look like them
"""Hold the markers to evidence: a tool in use counts, a word that looks like one does not.

The false cases are texts that satisfied a row in a real repository on 2026-12-22. Every
repository here is committed with Git and read through the audit's own view.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from processor_time_support import own_work
from tier0_release_support import release_view

from rigor_foundry.tier0_core_languages import evaluate_core_rows
from rigor_foundry.tier0_rules_f import AGPL, evaluate_foundation_rows
from rigor_foundry.tier0_rules_p import evaluate_publication_rows
from rigor_foundry.tier0_rules_r import evaluate_release_rows
from rigor_foundry.tier0_view import evidence_text

PROJECT = '[project]\nname = "demo"\nrequires-python = ">=3.12"\n'
CARGO = '[package]\nname = "demo"\nversion = "1.0.0"\n'
CI = ".github/workflows/ci.yml"
SCANS = "on: push\njobs:\n  scan:\n    steps:\n      - uses: codeql@0\n      - uses: scorecard@0\n"

QUIET = {
    "pyproject.toml": PROJECT,
    "Cargo.toml": CARGO,
    "Makefile": "scan:\n\tgitleaks git\n\tactionlint\n",
    CI: SCANS,
    "mkdocs.yml": "site_name: Demo\n",
    "docs/policy.md": "We follow SPEC 0.\n",
    "tools/release.sh": "echo release\n",
    "tools/words.py": "VALUE = 1\n",
    "_typos.toml": "[files]\n",
}
"""A repository to which every row below applies and which has none of the tools."""

MEASURED = {"benchmarks/speed.py": "RUNS = 3\n"}
"""Benchmarks, for the rows that apply only beside them."""

LOWEST = {
    "requirements/lowest.txt": "# This file was made by uv via the following command:\n"
    "#    uv pip compile --resolution lowest-direct pyproject.toml\npytest==9.0.0\n"
}
"""A lock that holds the lowest versions, which only its first lines tell."""

INSTALLER = {
    "tools/words.py": 'run([sys.executable, "-m", "pip", "install", "-r", "requirements/lowest.txt"])\n'
}
"""A script that installs this lock."""

NOTEBOOK = {
    "docs/demo.ipynb": '{"cells": []}\n',
    "tools/words.py": "from nbclient import NotebookClient\nNotebookClient(book).execute()\n",
}
"""A notebook, and a script that executes it."""

NEWEST = {
    CI: SCANS + "      - with: {python-version: 3.15.3}\n",
    "docs/policy.md": "We test the newest Python.\n",
}
"""The newest interpreter in the workflow, and no page that names the version policy."""

# REUSE-IgnoreStart
NOISE = {
    "pyproject.toml": PROJECT
    + "[tool.pytest.ini_options]\nxfail_strict = true\n"
    + '[tool.ruff.lint]\nselect = [\n    "S",  # bandit-class security rules\n]\n'
    + '# "hypothesis" and filterwarnings = ["error"] may follow.\n'
    + '[tool.demo]\nwords = ["one",# "hypothesis"\n    "two"]\n'
    + '# Compliance = "https://example.invalid/compliance"\n'
    + 'filterwarnings = ["default", "ignore:an error:UserWarning"]\n',
    "Makefile": QUIET["Makefile"]
    + "# SPDX-FileCopyrightText: 2026 Demo\n"
    + "licensing: ## Require copyright coverage, typos, vulture and yamllint\n"
    + "\tactionlint -shellcheck=\n"
    + "\tclang-format --Werror core.c\n"
    + "\tg++ -std=c++17 -Wall -Werror core.cpp\n"
    + "#\tpyright src\n",
    CI: "# A pyright job follows later.\n# SPDX-License-Identifier: Apache-2.0\n"
    + SCANS
    + "      # Finds the runner's free-threaded build too; an SBOM follows later.\n"
    + "      - name: REUSE compliance (SPDX licensing), VEX suppression, typosquatting\n"
    + "        with: {version: 0.13.15, python-version: 3.13.16}\n"
    + "      - run: helm v3.15.4, helm 3.16.3 and tags v3.16 and v3.16.0; pip install 'demo<3.16'\n"
    + "      - run: serve 3.150 as a 3.14target of 13.13t\n"
    + "        with: {allow-prereleases: false, auto-push: true, colloras: 1}\n"
    + "      - run: cargo bench -- --output-format bencher | python criterion_to_bencher.py\n"
    + "      - uses: demo/copyright-years@0\n",
    ".github/PULL_REQUEST_TEMPLATE.md": "- [ ] Checked with deptry, vale and cargo deny\n",
    ".github/ISSUE_TEMPLATE/BUG.MD": "- [ ] Checked with vulture and import-linter\n",
    "_typos.toml": "# Demo, typos configuration\n[files]\n",
    "mkdocs.yml": "site_name: Demo\ncopyright: 2026 Demo\nsite_description: Against a criterion\n",
    "tools/words.py": "VALUE = 1\n"
    + "from typing import TypeGuard\n"
    + "DIRECTIVE = r'pyright\\s*:\\s*ignore|pyright: ignore'\n"
    + "def score(hypothesis: str, row: Row) -> TypeGuard[str]:\n"
    + "    pairs = zip(row.premise, row.hypothesis, strict=True)\n"
    + "    detector = Detector(sanitizer=InputSanitizer())\n"
    + "    hypothesis_text = 'from hypothesis to proof'\n"
    + "    claim = row.get('hypothesis', '') or first(['hypothesis', 'claim'])\n"
    + "    criterion = Loss(activation_criterion=row['hypothesis'])\n"
    + "    return conscrives(\n        pairs,\n        strict=True,\n    )\n",
    "docs/api/hypothesis_checkpoint.md": "The uncertainty of a hypothesis.\n",
    "docs/assets/mutation_header.txt": "Demo\n",
    "src/demo/lease_mutations.py": "LEASES = 0\n",
}
# REUSE-IgnoreEnd
"""Words that look like the tools: other tools, other versions, remarks, prose and names."""


def _rows(root: Path, *parts: dict[str, str]) -> dict[str, str]:
    """Commit the files into a new released repository and return its file-based rows.

    Parameters
    ----------
    root : Path
        The new repository's directory.
    *parts : dict[str, str]
        Relative paths with their text; a later part wins.

    Returns
    -------
    dict[str, str]
        Row id to status, for the foundation, core and release rows.
    """
    files: dict[str, str] = {}
    for part in parts:
        files.update(part)
    view = release_view(root, files)
    return {
        **evaluate_foundation_rows(view),
        **evaluate_core_rows(view),
        **evaluate_release_rows(view),
    }


@pytest.mark.parametrize(
    "files",
    [
        {"requirements-dev.in": "pyright==1.1.414\nvulture>=2.16\ndeptry\n"},
        {"requirements-dev.in": "vulture\npyright\ndeptry[all]>=0.23\n"},
        {"tox.ini": "[testenv]\ndeps =\n    pyright\n    vulture\n    deptry\n"},
        {"pyproject.toml": PROJECT + 'dependencies = ["pyright", "vulture", "deptry>=0.23"]\n'},
        {"package.json": '{"name": "pyright", "devDependencies": {"pyright": "1.1.414"}}\n'},
        {"package.json": '{"description": "Locks pyright, the second type checker"}\n'},
        {".github/environment.yml": "dependencies:\n  - pyright\n  - vulture\n  - deptry\n"},
        {"Makefile": QUIET["Makefile"] + "\tpip install \\\n\tpyright\n\tuv add vulture deptry\n"},
        {"noxfile.py": 'session.install("pyright", "vulture", "deptry")\n'},
        {
            CI: SCANS
            + "      - name: Install Pyright\n        run: npm ci --prefix .github/pyright\n"
        },
        {CI: SCANS + "      - run: |\n          pip install \\\n            pyright\n"},
    ],
)
def test_an_installed_program_that_nothing_runs_shows_no_practice(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """A dependency, a locked version and a text that names a program leave the row open.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    files : dict[str, str]
        The files that name the programs.
    """
    rows = _rows(tmp_path / "repository", QUIET, files)
    assert (rows["C19"], rows["C24"], rows["C25"]) == ("gap", "gap", "gap")


@pytest.mark.parametrize("measured", [{}, MEASURED], ids=["plain", "with-benchmarks"])
def test_words_that_only_look_like_a_tool_change_no_row(
    tmp_path: Path, measured: dict[str, str]
) -> None:
    """A repository full of similar words is judged exactly like one without them.

    Parameters
    ----------
    tmp_path : Path
        Holds the two repositories.
    measured : dict[str, str]
        The benchmarks, when the repository has any.
    """
    quiet = _rows(tmp_path / "quiet", QUIET, measured)
    noisy = _rows(tmp_path / "noisy", QUIET, measured, NOISE)
    assert {row: (quiet[row], noisy[row]) for row in quiet if quiet[row] != noisy[row]} == {}
    assert "pending" not in {quiet[row] for row in quiet if row[0] in "CR"}


def _step(command: str) -> dict[str, str]:
    """Return the workflow with one more step.

    Parameters
    ----------
    command : str
        The step's key and value.

    Returns
    -------
    dict[str, str]
        The workflow file.
    """
    return {CI: f"{SCANS}      - {command}\n"}


def _make(command: str) -> dict[str, str]:
    """Return the Makefile with one more command.

    Parameters
    ----------
    command : str
        The command.

    Returns
    -------
    dict[str, str]
        The Makefile.
    """
    return {"Makefile": f"{QUIET['Makefile']}\t{command}\n"}


@pytest.mark.parametrize(
    ("row", "files"),
    [
        ("F04", {"mypy.ini": "[mypy]\nstrict = True\n"}),
        ("F04", {"pyproject.toml": PROJECT + "[tool.mypy]\nstrict = true  # every module\n"}),
        ("F04", {"pyproject.toml": PROJECT + "[tool.mypy]\n  strict = true\n"}),
        ("F05", _make("typos docs")),
        ("F07", _step("run: make sbom")),
        ("F07", _step("run: python tools/generate_sbom.py")),
        ("F07", _step("run: cyclonedx-py requirements requirements.txt")),
        ("F07", _step("run: syft dir:.")),
        ("F07", _step("run: trivy fs --format spdx-json .")),
        ("F15", _make("scriv collect")),
        ("F15", _make("towncrier build")),
        ("F17", _make("bandit -r src")),
        ("F22", {".pre-commit-config.yaml": "repos:\n  - hooks:\n      - id: shellcheck\n"}),
        ("F22", _step("uses: ludeeus/action-shellcheck@0")),
        ("F31", _step('with: {python-version: "3.15"}')),
        ("F31", _step("with: {python-version: 3.15.3}")),
        ("C02", {"pyproject.toml": PROJECT + 'dependencies = ["hypothesis>=6.0"]\n'}),
        ("C02", {"pyproject.toml": PROJECT + 'dependencies = ["hypothesis[numpy] ~= 6.0"]\n'}),
        ("C02", {"pyproject.toml": PROJECT + 'dependencies = ["hypothesis", "pytest"]\n'}),
        ("C02", {"pyproject.toml": PROJECT + 'dependencies = ["pytest", "hypothesis"]\n'}),
        ("C02", {"pyproject.toml": PROJECT + 'dependencies = ["hypothesis[numpy]"]\n'}),
        ("C02", _step("run: pip install pytest hypothesis pytest-cov")),
        ("C02", _step("run: uv run --with hypothesis pytest")),
        ("C02", {"requirements-dev.in": "pytest\nhypothesis\n"}),
        ("C02", _make("pip install \\\n\t  hypothesis \\\n\t  pytest")),
        ("C02", {".github/environment.yml": "dependencies:\n  - hypothesis\n"}),
        ("C02", _make("pytest --hypothesis-profile=ci")),
        ("C02", _step("env: {HYPOTHESIS_PROFILE: ci}")),
        ("C02", {"tools/words.py": "from hypothesis.strategies import text\n"}),
        ("C02", {"tools/words.py": "import hypothesis\n"}),
        ("C02", {"Cargo.toml": CARGO + '[dev-dependencies]\nproptest = "1.4"\n'}),
        ("C02", {"tests/unit/test_hypothesis_properties.py": "CASES = 1\n"}),
        ("C02", {"test/test_hypothesis_properties.py": "CASES = 1\n"}),
        ("C02", {"tests/hypothesis/tests/cases.py": "CASES = 1\n"}),
        ("C05", _step("run: cargo mutants --no-shuffle")),
        ("C06", {"Cargo.toml": CARGO + '[dev-dependencies]\ncriterion = "0.8"\n'}),
        ("C06", {"Cargo.toml": CARGO + '[dev-dependencies]\n  criterion = "^0.8"\n'}),
        ("C06", {"Cargo.toml": CARGO + "[dev-dependencies]\ncriterion = { version = 1 }\n"}),
        ("C06", {"Cargo.toml": CARGO + "[dev-dependencies]\ncriterion.workspace = true\n"}),
        ("C06", {"Cargo.toml": CARGO + '[dev-dependencies.criterion]\nversion = "0.8"\n'}),
        ("C06", _make("asv --config asv.conf.json run")),
        ("C06", _make("grep criterion::Criterion src/lib.rs")),
        ("C15", _step('with: {python-version: "3.14t"}')),
        ("C15", _step("name: Free-threaded lane")),
        ("C17", _step("uses: CodSpeedHQ/action@0") | MEASURED),
        ("C17", _step("uses: bencherdev/bencher@0") | MEASURED),
        ("C17", _step("run: bencher run 'cargo bench'") | MEASURED),
        ("C25", _make("pyright src")),
        ("C25", {"pyproject.toml": PROJECT + '[tool.basedpyright]\ntypeCheckingMode = "all"\n'}),
        ("C19", _make("deptry .")),
        ("C21", _make("pip install git+https://example.invalid/tool.git#egg=pytest-randomly")),
        ("C24", _step("run: vulture src || test $? -eq 3")),
        ("C24", {"pyproject.toml": PROJECT + "[tool.vulture]\nmin_confidence = 80\n"}),
        ("C24", {"tools/words.py": 'run([sys.executable, "-I", "-m", "vulture", *paths])\n'}),
        ("C25", {"tools/words.py": 'CHECK = ("python", "-m", "basedpyright", "src")\n'}),
        ("C20", _step("run: uv sync --resolution lowest-direct")),
        ("C20", _step("run: pip install --require-hashes -r ./requirements/lowest.txt") | LOWEST),
        ("C20", _step("run: python tools/words.py") | LOWEST | INSTALLER),
        ("C30", _step("run: python tools/words.py") | NOTEBOOK),
        ("C26", _step("name: arm\n    runs-on: ubuntu-24.04-arm")),
        ("C26", _step("with: {runner: ubuntu-latest-arm}")),
        ("C26", _step("name: arm\n    runs-on: [self-hosted, Linux, ARM64]")),
        ("C27", _step('with: {python-version: "3.16"}')),
        ("C27", _step("with: {python-version: 3.16.0-alpha.3}")),
        ("C27", _step("with: {python-version: 3.16.0b1}")),
        ("C27", _step("with: {python-version: 3.16-dev}")),
        ("C27", _step("with: {allow-prereleases: true}")),
        ("C29", {"pyproject.toml": PROJECT + 'filterwarnings = ["error"]\n'}),
        ("C29", {"pyproject.toml": PROJECT + 'filterwarnings = ["default", "error"]\n'}),
        ("C29", {"pytest.ini": "[pytest]\nfilterwarnings = error\n"}),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    default\n    error\n"}),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    default\n    ignore:a\n    error\n"}),
        ("C29", {".pytest.toml": "[pytest]\nfilterwarnings = ['error::Warning']\n"}),
        (
            "C29",
            {
                "pytest.toml": "[pytest]\nfilterwarnings = [\n"
                + "    'error::DeprecationWarning',\n    'error',\n    'ignore::ImportWarning',\n]\n"
            },
        ),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings = error::UserWarning\n    error\n"}),
        ("C29", {"pytest.ini": "[pytest]\nfilterwarnings =\n    default\n\n    error\n"}),
        ("C29", {"pytest.ini": "[pytest]\nfilterwarnings =\n    default\n  \t\n\n    error\n"}),
        ("C29", {"pytest.ini": "[pytest]\nfilterwarnings =\n    default\n# why\n    error\n"}),
        ("C29", {"pytest.ini": "[pytest]\nfilterwarnings =\n\n    error\n"}),
        ("C29", {"pytest.ini": "[pytest]\r\nfilterwarnings =\r\n\r\n    error\r\n"}),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    ignore:a[0]\n    error\n"}),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    ignore:a=0\n    error\n"}),
        ("C29", {"pytest.toml": "filterwarnings = [" + '"default", ' * 120 + "'error']\n"}),
        ("C29", {"pytest.ini": "[pytest]\naddopts = -k 'a;b' -W error\n"}),
        ("C29", _make("pytest -W error")),
        ("C29", _make("python -W 'error::Warning' -m pytest")),
        ("C29", _make("python3.12 -Werror -m pytest")),
        ("C29", _make("pytest -q -Werror")),
        ("C29", _make("pytest tests/python_words.py -Werror")),
        ("C29", _make("python -m pytest -Werror")),
        ("C29", {"pytest.toml": "filterwarnings = ['ignore:a[0]', \"b\\\"\", 'error']\n"}),
        ("C29", {"pytest.toml": "filterwarnings =\t['error']\n"}),
        ("C33", _make("pytest --typeguard-packages=demo")),
        ("C33", {"tools/words.py": "from beartype import beartype\n"}),
        ("C35", _make('RUSTFLAGS="-Zsanitizer=address" cargo test')),
        ("C35", _make("RUSTFLAGS='-Z sanitizer=thread' cargo test")),
        ("C35", _make("cargo fuzz run parse --sanitizer=leak")),
        ("C35", _step("with: {sanitizer: address}")),
        ("C35", _step('with: {"sanitizer": "undefined"}')),
        ("C35", _step("with: {sanitizer: [address, undefined]}")),
        ("C35", _step("with: {sanitizers: ['coverage', 'memory']}")),
        ("C35", _step("with:\n          sanitizer:\n            - address")),
        (
            "C35",
            _step("with:\n          sanitizer:\n            - coverage\n            - 'thread'"),
        ),
        ("C35", _make("cc -fsanitize=undefined core.c")),
        ("C35", _step("run: LD_PRELOAD=$lib/asan_with_fuzzer.so python fuzz.py")),
        ("C35", {"tools/words.py": 'RUN = "AddressSanitizer (cargo-fuzz default)"\n'}),
        (
            "C49",
            {"src/demo/units.py": "# CODATA recommended values, edition 2022.\nC = 299792458\n"},
        ),
        (
            "C49",
            {
                "native/units.rs": "/// The 2022 CODATA adjustment.\npub const C: u32 = 299792458;\n"
            },
        ),
        ("C50", {"benchmarks/results/speed.json": '{"uncertainty": 0.1}\n'}),
        ("C50", {"core/bench/speed.toml": "standard_uncertainty_ns = 3\n"}),
        ("C50", {"benchmarks/speed.py": "class Run:\n    uncertainty_us: float | None\n"}),
        ("C50", {"benchmarks/results/speed.csv": "name,mean_ns,standard_uncertainty_ns\na,2,1\n"}),
        ("C50", {"benchmarks/results/speed.csv": '"uncertainty","mean"\n1,2\n'}),
        ("C50", {"benchmarks/results/speed.tsv": "mean\tuncertainty_ns\r\n2\t1\r\n"}),
        ("C50", {"benchmarks/results/a/speed.json": '{"a": 1, "Uncertainty_ns": 1.05e-3}\n'}),
        (
            "C50",
            {"benchmarks/speed.json": '{\n  "expanded_uncertainty": {\n    "ns": 3\n  }\n}\n'},
        ),
        ("C50", {"bench/speed.yaml": "- uncertainty: '0.5 ms'\n"}),
        ("C50", {"benchmarks/README.md": "| Tool | Mean and expanded uncertainty |\n"}),
        ("C50", {"benchmarks/speed.py": 'ROW = {"uncertainty": np.std(RUNS) / 2}\n'}),
        ("C50", {"benchmarks/speed.py": "uncertainty = numpy.std(RUNS)\n"}),
        ("C50", {"native/bench/speed.rs": "let uncertainty: f64 = deviation / root;\n"}),
        ("R14", _step("run: vexctl create")),
        ("R14", _step("with: {files: release.openvex.json}")),
        ("R14", _step("with: {files: dist/vex.cdx.json}")),
        ("R22", _step("run: oras attach image") | _step("with: {push: true}\n      - run: oras")),
    ],
)
def test_a_tool_in_use_satisfies_its_row(tmp_path: Path, row: str, files: dict[str, str]) -> None:
    """Each accepted form of the evidence closes its row by itself.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    row : str
        The profile row.
    files : dict[str, str]
        The files that show the tool in use.
    """
    assert _rows(tmp_path / "repository", QUIET, files)[row] == "y"


@pytest.mark.parametrize(
    ("row", "files", "status"),
    [
        ("C05", _make("mutmut run"), "check"),
        ("C05", _make("cosmic-ray exec"), "check"),
        ("C05", _make("cargo mutants"), "check"),
        ("C05", {"tools/guard_mutation.py": "GUARDS = 1\n"}, "check"),
        ("C05", {"scripts/mutation.sh": "echo run\n"}, "check"),
        ("C05", {".github/workflows/mutation.yml": "on: push\n"}, "check"),
        ("C05", {"tools/diff_mutant_gate.py": "GUARDS = 1\n"}, "check"),
        ("C05", {".github/workflows/mutants.yml": "on: push\n"}, "check"),
        ("C05", {"tests/test_mutation_guard.py": "CASES = 1\n"}, "check"),
        ("C05", {"pkg/tests/unit/mutant_cases.json": "[]\n"}, "check"),
        ("C05", {"src/demo/mutation.py": "LEASES = 0\n"}, "gap"),
        ("C05", {"tools/permutation_table.py": "ORDER = 3\n"}, "gap"),
        ("C05", {"scripts/commutation_relations.py": "ORDER = 3\n"}, "gap"),
        ("C05", {"tests/test_permutation.py": "ORDER = 3\n"}, "gap"),
        ("C05", {"docs/latest/mutation.md": "Demo\n"}, "gap"),
        ("C29", {"pytest.ini": "[pytest]\n; filterwarnings = error\n"}, "gap"),
        ("C29", {"setup.cfg": "[tool:pytest]\n  ; filterwarnings = error\n"}, "gap"),
        ("C29", {".importlinter": "[importlinter]\n; filterwarnings = error\n"}, "gap"),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    ; error\n    default\n"}, "gap"),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    default\n\nerror = 1\n"}, "gap"),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\nerror = 1\n"}, "gap"),
        ("C29", _make("python build.py -Werror-implicit"), "gap"),
        ("C26", _step("with: {arch: aarch64}"), "check"),
        ("C26", _step("with: {platforms: linux/arm64}"), "check"),
        ("C26", _step("name: arm\n    runs-on: [self-hosted, macOS, ARM64]"), "check"),
        (
            "C26",
            _step("name: arm\n    runs-on: [self-hosted, Linux]\n    env: {ARCH: ARM64}"),
            "check",
        ),
        ("C26", _step("with: {runner: ubuntu-24.04-armour}"), "gap"),
        ("C20", LOWEST, "gap"),
        ("C20", _step("run: cat requirements/lowest.txt") | LOWEST, "gap"),
        (
            "C20",
            _step("run: pip install -r requirements/lowest.txt")
            | {"requirements/lowest.txt": "# never made with lowest versions\npytest==9.1.1\n"},
            "gap",
        ),
        ("C24", {"tools/words.py": 'run(["pip", "install", "vulture"])\n'}, "gap"),
        ("C30", NOTEBOOK, "gap"),
        ("C30", _step("run: mypy tools/words.py") | NOTEBOOK, "gap"),
        ("C29", _make("pytest -c filterwarnings=errors.ini"), "gap"),
        (
            "C29",
            {"pytest.toml": "[pytest]\nfilterwarnings = ['error::pytest.PytestConfigWarning']\n"},
            "gap",
        ),
        ("C29", {"pytest.toml": "[pytest]\nfilterwarnings = ['error:old name']\n"}, "gap"),
        ("C29", {"tox.ini": "[pytest]\nfilterwarnings =\n    error::Warning:demo\n"}, "gap"),
        ("C29", _make("gcc python_demo.c pytest.c -Werror"), "gap"),
        ("C29", _make("pytest -W error::ResourceWarning"), "gap"),
        ("C29", _make("python -W 'error::Warning.demo' -m pytest"), "gap"),
        ("C29", _make("python -Werror::DeprecationWarning -m pytest"), "gap"),
        ("C50", MEASURED | {"benchmarks/results.md": "GUM uncertainty is not stated.\n"}, "check"),
        ("C50", MEASURED | {"benchmarks/notes.md": "Speed, uncertainty, and memory.\n"}, "check"),
        ("C50", MEASURED | {"benchmarks/results/speed.json": '{"ns": 21031300}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/notes.md": "Energy follows ISO/IEC 21031.\n"}, "check"),
        ("C50", MEASURED | {"docs/speed.json": '{"uncertainty": 0.1}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/speed.json": '{"uncertainty": null}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/speed.json": '{"runs": 1, "uncertainty": 0}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/speed.json": '{"uncertainty": 0.0, "a": 1}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/speed.json": '{"uncertainty": {}, "a": 1}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/speed.json": '{"uncertainty": "later"}\n'}, "check"),
        ("C50", MEASURED | {"benchmarks/speed.yaml": "uncertainty:\nmean: 3\n"}, "check"),
        ("C50", MEASURED | {"benchmarks/a.md": "The uncertainty: we measured none.\n"}, "check"),
        ("C50", {"benchmarks/speed.py": "A = 1  # TODO uncertainty: later\n"}, "check"),
        ("C50", {"benchmarks/speed.py": "uncertainty = None\n"}, "check"),
        ("C50", {"benchmarks/speed.py": "uncertainty = 0.0\n"}, "check"),
        ("C50", {"benchmarks/speed.py": 'ROW = {"uncertainty": "TODO"}\n'}, "check"),
        ("C50", {"bench/speed.rs": "// uncertainty: later\n"}, "check"),
        ("C50", {"bench/speed.js": "const uncertainty = null;\n"}, "check"),
        (
            "C35",
            _step("with:\n          sanitizer:\n            - none\n          memory: 8"),
            "gap",
        ),
        ("C35", _make("tool --sanitizer=[none] memory"), "gap"),
        ("R14", _step("run: sort vex.txt > report.json"), "gap"),
        ("C49", {"src/demo/units.py": "from scipy.constants import c\n"}, "check"),
        ("C49", {"src/demo/units.py": "C = 299792458  # CODATA 2018, checked in 2022\n"}, "check"),
        ("C49", {"docs/units.md": "The values follow the 2022 CODATA adjustment.\n"}, "check"),
        ("C49", {"tests/test_units.py": "EDITION = 'CODATA 2022'\n"}, "check"),
        ("C49", {"vendor/units/units.py": "EDITION = 'CODATA 2022'\n"}, "check"),
        ("C49", {"COMPLIANCE.md": "| CODATA 2022 Physical Constants | planned |\n"}, "check"),
        (
            "C49",
            {"conformance/release-claims.json": '{"name": "CODATA 2022 Physical Constants"}\n'},
            "check",
        ),
        ("C49", {"changelog.d/+units.added.md": "- The constants of CODATA 2022.\n"}, "check"),
        ("F31", NEWEST | {"changelog.d/+python.changed.md": "- SPEC 0 is followed.\n"}, "gap"),
        ("F31", NEWEST | {"CHANGELOG.md": "- SPEC 0 is followed.\n"}, "gap"),
    ],
)
def test_a_hint_of_a_practice_is_not_the_practice(
    tmp_path: Path, row: str, files: dict[str, str], status: str
) -> None:
    """A name that may mean something else asks for a check or leaves the row open.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    row : str
        The profile row.
    files : dict[str, str]
        The files that only hint at the practice.
    status : str
        The expected status.
    """
    assert _rows(tmp_path / "repository", QUIET, files)[row] == status


def test_a_remark_in_the_manifest_declares_no_licence(tmp_path: Path) -> None:
    """The licence row reads the declaration and not the remark beside it.

    Parameters
    ----------
    tmp_path : Path
        Holds the two repositories.
    """
    text = {"LICENSE": "GNU AFFERO GENERAL PUBLIC LICENSE\n"}
    declared = {"pyproject.toml": f'{PROJECT}license = "{AGPL}"\n'}
    remarked = {"pyproject.toml": f'{PROJECT}license = "MIT"  # was {AGPL}\n'}
    assert _rows(tmp_path / "declared", QUIET, text, declared)["F32"] == "y"
    assert _rows(tmp_path / "remarked", QUIET, text, remarked)["F32"] == "gap"


HARD_TOML = '''# "opening"
[demo]  # a "quoted" remark """
plain = "one # two"  # "three"
raw = 'C:\\'  # "four"
long = """
kept # \\""" still kept
"""  # "five"
quoted = """"six # seven""""  # "eight"
raw_long = \'\'\'nine # ten\'\'\'\'  # "eleven"
closing = [\'\'\'nine\'\'\'\', \'ten # kept\']  # "fourteen"
raw_lines = \'\'\'
still # kept
\'\'\'  # "fifteen"
escaped = "say \\" # kept"  # "sixteen"
empty = ""# "twelve"
items = ["a",# "thirteen"
  "b"]
'''
"""Every string form of TOML, each with a ``#`` inside or a remark right behind it."""


def test_the_remarks_of_a_manifest_go_and_its_strings_stay() -> None:
    """A reduced TOML file has the same values, and nothing of its remarks is left."""
    reduced = evidence_text("pyproject.toml", HARD_TOML)
    assert tomllib.loads(reduced) == tomllib.loads(HARD_TOML)
    remarks = (
        "opening remark three four five eight eleven twelve thirteen fourteen fifteen sixteen"
    )
    assert [word for word in remarks.split() if word in reduced] == []


def test_a_broken_manifest_shows_only_its_whole_lines() -> None:
    """A string that nothing closes shows nothing, and the lines around it still count.

    No program can read such a file, so its open string is no evidence. One on a single
    line ends with that line; a longer one takes the rest of the file, as in TOML.
    """
    broken = 'open = "one # two\nnext = 1  # gone\nlast = """three # four\nafter = 5\n'
    assert evidence_text("demo.toml", broken) == "open = \nnext = 1  \nlast = "
    broken = "open = 'one # two\nnext = 'kept # here'  # gone\nlast = '''three\nafter = 5\n"
    assert evidence_text("demo.toml", broken) == "open = \nnext = 'kept # here'  \nlast = "


HOOK = """repos:
  - repo: local
    hooks:
      - id: subject
        stages: [commit-msg]
        entry: """
"""A commit-message hook up to its command."""

STEP = "      - run: "


@pytest.mark.parametrize(
    ("path", "opening", "part"),
    [
        ("pyproject.toml", "", '"\\'),
        ("pyproject.toml", "", '"""\\'),
        ("pyproject.toml", "", "\n'''\n\"x"),
        ("Makefile", "", "sanitizer: ["),
        ("Makefile", "", "- sanitizer: "),
        ("Makefile", "", "filterwarnings = ["),
        ("Makefile", "", "filterwarnings = ['a', \""),
        ("Makefile", "filterwarnings =", " "),
        ("Makefile", "", " filterwarnings =\n"),
        ("Makefile", "filterwarnings =", "\n"),
        ("Makefile", "filterwarnings =", "\n \t"),
        ("Makefile", "filterwarnings =", " a\n\n"),
        ("Makefile", "filterwarnings =\n a", "a"),
        ("Makefile", "", "pytest "),
        ("Makefile", "", "pip install "),
        ("Makefile", "", "vex."),
        ("Makefile", "", "\n"),
        ("Makefile", "", "reuse --root "),
        ("Makefile", "", "griffe "),
        ("Makefile", "", "clippy "),
        ("Makefile", "", "mkdocs build "),
        ("Makefile", "", "sphinx-build "),
        ("Makefile", "", "SPHINXOPTS "),
        ("pytest.ini", "", " ;"),
        ("pyproject.toml", "", "\n"),
        ("pyproject.toml", "license = ", "{"),
        ("CITATION.cff", "", "\n"),
        (".pre-commit-config.yaml", "", "\n"),
        (".pre-commit-config.yaml", "", "stages: ["),
        (".pre-commit-config.yaml", HOOK, "& "),
        (".pre-commit-config.yaml", HOOK, "A=;"),
        (".pre-commit-config.yaml", HOOK, "then a/"),
        (".pre-commit-config.yaml", HOOK, "A=do "),
        (".pre-commit-config.yaml", HOOK + "|\n", "          A=1\n"),
        (".pre-commit-config.yaml", HOOK + "|\n", "          python -B\n"),
        (".pre-commit-config.yaml", HOOK + "|\n", "          A=1 \\\n"),
        (".github/workflows/lanes.yml", "", "runs-on: "),
        (CI, STEP, "nbconvert "),
        (CI, STEP, "./pydoclint"),
        (CI, STEP, "predicate-type:"),
        (CI, STEP, "& "),
        ("Makefile", "pyright\n", "npx -"),
        ("Makefile", "pyright\nuses: ", "a/"),
        ("package.json", '"pyright"', '"a": "'),
        (CI, STEP + "|\n", "          A=1\n"),
        (CI, STEP + "|\n", "          x/python.  -W\n"),
        (CI, STEP + ">\n", "          A=1\n"),
        ("README.md", "", "!["),
        ("README.md", "", "<img "),
        ("README.md", "", "actions/workflows/"),
        ("README.md", "# ", " "),
    ],
)
def test_a_hostile_file_cannot_stop_the_audit(
    tmp_path: Path, path: str, opening: str, part: str
) -> None:
    """A long text that opens the same thing again and again is read in linear time.

    A reader that starts over at each opening needs over a hundred times as long as for
    ordinary text. Both texts have 200 kB and are read in this process, so the limit
    follows the machine, and its other work does not count.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    path : str
        The configuration file.
    opening : str
        How the text starts.
    part : str
        What the file repeats.
    """
    spent: list[float] = []
    for start, repeated in (("", "plain words in a row\n"), (opening, part)):
        text = QUIET.get(path, "") + start + repeated * (200_000 // len(repeated))
        view = release_view(tmp_path / f"repository-{len(spent)}", {**QUIET, path: text})
        with own_work(spent):
            rows = {
                **evaluate_foundation_rows(view),
                **evaluate_core_rows(view),
                **evaluate_release_rows(view),
                **evaluate_publication_rows(view),
            }
    assert spent[1] < 5 * spent[0]
    assert (rows["C29"], rows["C35"]) == ("gap", "gap")


def test_a_word_like_the_registry_client_leaves_a_pushed_image_open(tmp_path: Path) -> None:
    """The registry row applies to a pushed image, and only the client itself closes it.

    Parameters
    ----------
    tmp_path : Path
        Holds the repository.
    """
    files = _step("with: {push: true, tags: demo/auroras}")
    assert _rows(tmp_path / "repository", QUIET, files)["R22"] == "gap"
