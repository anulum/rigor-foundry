# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 core rows
"""The 50 core rows of the Tier 0 v2 profile, C01–C50.

Ported from the ecosystem's reviewed Tier 0 v2 checker (its core rows and the
C08, C11, C23 and C48 rules; sha256 ``78c962c9…``), marker for marker. A row
reads the committed tree through a :class:`~rigor_foundry.tier0_view.Tier0View`
and returns ``y``, ``gap``, ``check``, ``n/a``, ``owner`` or ``pending``. The
module stays AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the
rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import ast
import re
import tomllib
from collections.abc import Callable

from .tier0_rules_f import docker
from .tier0_view import Rule, Status, Tier0View, always, at, stage
from .tier0_workflow_yaml import run_invokes_python_script, workflow_run_blocks

WEIGHT_FILE_RE = re.compile(r"\.(safetensors|pkl|pickle|pt|pth)$", re.IGNORECASE)


UNSAFE_WEIGHT_RE = re.compile(r"\.(pkl|pickle|pt|pth)$", re.IGNORECASE)


TEST_PATH_RE = re.compile(r"(^|/)(tests?|fixtures?|testdata)/", re.IGNORECASE)


# Ruff selects pydocstyle by prefix: ``D`` for the whole family, the prefix and a
# category number for one category; category 1 is the missing-docstring rules.
PYDOCSTYLE = "D"
MISSING_DOCSTRING_CATEGORY = f"{PYDOCSTYLE}1"
PUBLIC_DOCSTRING_RULES = frozenset(
    {PYDOCSTYLE, MISSING_DOCSTRING_CATEGORY, "D100", "D101", "D102", "D103"}
)


def notebooks(view: Tier0View) -> bool:
    """Return whether the repository tracks a Jupyter notebook."""
    return view.file(r"\.ipynb$")


def fuzz_targets(view: Tier0View) -> bool:
    """Return whether the repository holds fuzz targets."""
    return view.file(r"(^|/)fuzz/") or view.has(r"atheris|cargo[- ]fuzz")


def benchmarks(view: Tier0View) -> bool:
    """Return whether the repository holds benchmarks."""
    return view.file(r"(^|/)bench(marks)?/") or view.has(r"criterion|asv\.conf")


def lean(view: Tier0View) -> Status:
    """C11: a Lean project, mandatory under the uniform flagship standard."""
    ok = view.file(r"(^|/)(lean-toolchain|lakefile\.(lean|toml))$")
    return stage(view, "C", lambda: ok, True, "gap")


def _script_calls_griffe_breaking(src: str) -> bool:
    """Return True iff ``src`` parses as Python, imports ``griffe``, and calls ``find_breaking_changes(...)``."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return False
    mod_aliases: set[str] = set()
    fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "griffe":
                    mod_aliases.add(alias.asname or "griffe")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "griffe" or mod.startswith("griffe."):
                for alias in node.names:
                    if alias.name == "find_breaking_changes":
                        fn_aliases.add(alias.asname or "find_breaking_changes")
    if not mod_aliases and not fn_aliases:
        return False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name) and func.id in fn_aliases:
            return True
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "find_breaking_changes"
            and isinstance(func.value, ast.Name)
            and func.value.id in mod_aliases
        ):
            return True
    return False


def has_python_api_break_gate(view: Tier0View) -> bool:
    """C08: accept ``griffe check`` or a CI ``run:`` Python invocation calling ``find_breaking_changes``."""
    if view.has(r"griffe\b[^\n]*check|griffe check"):
        return True
    if not view.tool_scripts:
        return False
    runs = workflow_run_blocks(view)
    if not runs:
        return False
    # build_view keeps only tools/*.py and scripts/*.py, the checker's tool-script pattern.
    for rel, src in view.tool_scripts.items():
        if any(
            run_invokes_python_script(cmd, rel) for cmd in runs
        ) and _script_calls_griffe_breaking(src):
            return True
    return False


def trained_weights_status(view: Tier0View) -> Status:
    """C48: no unsafe pickle/PyTorch weights in releases; signed safetensors; test fixtures emit ``check``."""
    if not view.project:
        return "pending"
    weight_files = [f for f in view.tracked_files() if WEIGHT_FILE_RE.search(f)]
    if not weight_files:
        return "n/a"
    non_test = [f for f in weight_files if not TEST_PATH_RE.search(f)]
    if not non_test:
        return "check"
    if any(UNSAFE_WEIGHT_RE.search(f) for f in non_test):
        return "gap"
    return (
        "y" if view.has(r"cosign|sigstore|minisign|\.sig\b", view.wf + "\n" + view.cfg) else "gap"
    )


def has_docstring_enforcement(view: Tier0View) -> bool:
    """C23: ``interrogate``, or Ruff pydocstyle selected without ignoring ``D100``-``D103``.

    Selecting the whole family, its missing-docstring category or ``ALL`` counts; ignoring
    the family, that category or any of the four public-object rules does not.
    """
    if view.has(r"interrogate"):
        return True
    if not view.pyproject.strip():
        return False
    try:
        parsed = tomllib.loads(view.pyproject)
    except tomllib.TOMLDecodeError:
        return False
    ruff = parsed.get("tool", {}).get("ruff", {})
    if not isinstance(ruff, dict):
        return False
    lint = ruff.get("lint", {})
    sections = [s for s in (ruff, lint) if isinstance(s, dict)]
    selected: set[str] = set()
    ignored: set[str] = set()
    for sec in sections:
        for key in ("select", "extend-select"):
            vals = sec.get(key)
            if isinstance(vals, list):
                selected.update(str(v) for v in vals)
        for key in ("ignore", "extend-ignore"):
            vals = sec.get(key)
            if isinstance(vals, list):
                ignored.update(str(v) for v in vals)
    if not ({PYDOCSTYLE, MISSING_DOCSTRING_CATEGORY, "ALL"} & selected):
        return False
    return not bool(PUBLIC_DOCSTRING_RULES & ignored)


def _c(
    ok: Callable[[Tier0View], bool],
    applies: Callable[[Tier0View], bool] = always,
    absent: Status = "gap",
) -> Rule:
    """Return the rule of a core row."""
    return at("C", ok, applies, absent)


C_ROWS: tuple[tuple[str, Rule], ...] = (
    ("C01", _c(lambda view: view.project and view.file(r"py\.typed$"))),
    ("C02", _c(lambda view: view.has(r"hypothesis|proptest") or view.file(r"hypothesis"))),
    ("C03", _c(lambda view: view.file(r"(^|/)fuzz/") or view.has(r"atheris|cargo[- ]fuzz"))),
    (
        "C04",
        _c(
            lambda view: (
                view.has(r"clusterfuzzlite|oss-fuzz") or view.file(r"^\.clusterfuzzlite/")
            ),
            fuzz_targets,
        ),
    ),
    (
        "C05",
        _c(lambda view: view.has(r"mutmut|cosmic.?ray|cargo.?mutants") or view.file(r"mutation")),
    ),
    (
        "C06",
        _c(lambda view: view.file(r"(^|/)bench(marks)?/") or view.has(r"criterion|asv\.conf")),
    ),
    ("C07", _c(lambda view: view.has(r"doctest-modules|doctest-glob|--doctest|xdoctest|sybil"))),
    (
        "C08",
        _c(
            lambda view: (
                has_python_api_break_gate(view)
                and (not view.cargo or view.has(r"cargo[- ]semver-checks"))
            )
        ),
    ),
    ("C09", _c(lambda view: notebooks(view) or view.file(r"^docs/(tutorials?|examples?)/"))),
    (
        "C10",
        _c(lambda view: view.has(r"codecov", view.wf) and view.has(r"codecov\.io", view.readme)),
    ),
    ("C11", lean),
    (
        "C12",
        _c(lambda view: view.has(r"cargo doc|RUSTDOCFLAGS", view.wf), lambda view: view.cargo),
    ),
    (
        "C13",
        _c(
            lambda view: view.has(r"cargo[- ]audit") and view.has(r"cargo[- ]deny"),
            lambda view: view.cargo,
        ),
    ),
    (
        "C14",
        _c(lambda view: view.has(r"\bmiri\b") and view.has(r"\bkani\b"), lambda view: view.cargo),
    ),
    (
        "C15",
        _c(lambda view: view.has(r"3\.1[3-6]t|free-?threaded", view.wf), lambda view: view.native),
    ),
    ("C16", _c(docker, absent="check")),
    ("C17", _c(lambda view: view.has(r"codspeed|bencher", view.wf), benchmarks, absent="owner")),
    (
        "C18",
        _c(
            lambda view: (
                view.has(r"import-linter|importlinter|lint-imports")
                or view.file(r"^\.importlinter$")
            )
        ),
    ),
    ("C19", _c(lambda view: view.has(r"\bdeptry\b"))),
    ("C20", _c(lambda view: view.has(r"lowest-direct|resolution[= ]lowest"))),
    ("C21", _c(lambda view: view.has(r"pytest-randomly"))),
    ("C22", _c(lambda view: view.has(r"\bxenon\b\s+--|radon cc|\"C90\"|\"C901\""))),
    ("C23", _c(has_docstring_enforcement)),
    ("C24", _c(lambda view: view.has(r"\bvulture\b"))),
    ("C25", _c(lambda view: view.has(r"pyright"))),
    ("C26", _c(lambda view: view.has(r"ubuntu-2[24]\.04-arm|aarch64", view.wf))),
    ("C27", _c(lambda view: view.has(r"3\.16|allow-prereleases", view.wf))),
    (
        "C28",
        _c(
            lambda view: view.has(
                r"canary|upgrade-deps|latest-deps|--resolution[= ]highest", view.wf
            )
        ),
    ),
    ("C29", _c(lambda view: view.has(r"filterwarnings\s*=\s*\[\s*[\"']error|-W\s*error"))),
    (
        "C30",
        _c(
            lambda view: view.has(
                r"nbmake|nbval|papermill|nbconvert[^\n]*--execute|ExecutePreprocessor|nbclient",
                view.wf,
            ),
            notebooks,
        ),
    ),
    ("C31", _c(lambda view: view.has(r"\bpint\b|astropy\.units|\bunyt\b"), absent="check")),
    ("C32", _c(lambda view: view.tree(r"RuleBasedStateMachine", "tests"), absent="check")),
    ("C33", _c(lambda view: view.has(r"typeguard|beartype"))),
    (
        "C34",
        _c(
            lambda view: view.has(r"syrupy|approvaltests|pytest-regressions|inline-snapshot"),
            absent="check",
        ),
    ),
    (
        "C35",
        _c(lambda view: view.has(r"-Zsanitizer|sanitizer=|fsanitize"), lambda view: view.native),
    ),
    (
        "C36",
        _c(
            lambda view: view.has(r"\bloom\b"),
            lambda view: (
                view.cargo
                and view.tree(r"Atomic[A-Z][a-z0-9]+|Mutex<|RwLock<|Condvar|sync::mpsc", "*.rs")
            ),
        ),
    ),
    ("C37", _c(lambda view: view.has(r"cargo[- ]careful"), lambda view: view.cargo)),
    (
        "C38",
        _c(
            lambda view: view.has(r"cargo[- ]hack"),
            lambda view: view.cargo and view.has(r"^\[features\]"),
        ),
    ),
    (
        "C39",
        _c(
            lambda view: (
                view.has(r"^rust-version\s*=") and view.has(r"msrv|rust-version", view.wf)
            ),
            lambda view: view.cargo,
        ),
    ),
    ("C40", _c(lambda view: view.has(r"llvm-cov|tarpaulin|grcov"), lambda view: view.cargo)),
    (
        "C41",
        _c(
            lambda view: view.tree(r"#!\[forbid\(unsafe_code\)\]", "*.rs"), lambda view: view.cargo
        ),
    ),
    (
        "C42",
        _c(
            lambda view: view.has(r"clippy[^\n]*(-D\s*warnings|--deny\s*warnings)"),
            lambda view: view.cargo,
        ),
    ),
    ("C43", _c(lambda view: view.has(r"cargo[- ](machete|udeps|shear)"), lambda view: view.cargo)),
    (
        "C44",
        _c(lambda view: view.file(r"(?i)model[-_]?card|data[-_]?card|datasheet"), absent="check"),
    ),
    (
        "C45",
        _c(
            lambda view: view.has(r"\bdvc\b|datalad") or view.file(r"^\.dvc/|^\.datalad/"),
            absent="check",
        ),
    ),
    (
        "C46",
        _c(
            lambda view: (
                view.has(r"^\s*license\s*=", view.pyproject)
                and view.has(r"^\s*license-files\s*=", view.pyproject)
            ),
            lambda view: bool(view.pyproject),
        ),
    ),
    (
        "C47",
        _c(lambda view: view.file(r"(^|/)pylock[^/]*\.toml$"), lambda view: bool(view.pyproject)),
    ),
    ("C48", trained_weights_status),
    ("C49", _c(lambda view: view.tree(r"CODATA|scipy\.constants|codata"), absent="check")),
    ("C50", _c(lambda view: view.tree(r"\bGUM\b|uncertainty|21031"), benchmarks, absent="check")),
)


def evaluate_core_rows(view: Tier0View) -> dict[str, Status]:
    """Return the status of every core row for one repository.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    dict[str, Status]
        Row id to status, in profile order.
    """
    return {row_id: rule(view) for row_id, rule in C_ROWS}
