# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 core rows
"""The 50 core rows of the Tier 0 v2 profile, C01–C50.

Ported from the ecosystem's reviewed Tier 0 v2 checker (its core rows and the
C08, C11 and C48 rules), with the amended C23 docstring gate. A row
reads the committed tree through a :class:`~rigor_foundry.tier0_view.Tier0View`
and returns ``y``, ``gap``, ``check``, ``n/a``, ``owner`` or ``pending``. The
module stays AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid modules, by the
rights holder's decision recorded in ``REUSE.toml``.

Each rule here is written for the repository as a whole. Which languages it knows, and what
a row means in a repository of several languages, is in
:mod:`rigor_foundry.tier0_core_languages`.
"""

from __future__ import annotations

import ast
import re
import tomllib
from collections.abc import Callable, Mapping

from .python_syntax import parse_python
from .tier0_commit_hooks import run_invokes_python_script
from .tier0_core_evidence import (
    ARM_RUNNER,
    NEXT_PYTHON,
    SANITIZER,
    WARNINGS_ARE_ERRORS,
    benchmarks,
    executes_notebooks,
    fuzz_targets,
    measured_uncertainty,
    names_mutation_tests,
    notebooks,
    python_mutation_tests,
    python_property_tests,
    runs_minimum_rust,
    runs_program,
    rust_mutation_tests,
    rust_property_tests,
    tests_the_lowest_versions,
)
from .tier0_hosted_commands import hosted_commands
from .tier0_javascript import publishes_an_npm_library
from .tier0_lean import lean_proofs
from .tier0_package_scope import (
    NO_PACKAGE,
    could_hold_a_package,
    could_hold_a_python_package,
)
from .tier0_published_crates import publishes_a_library
from .tier0_rules_f import docker
from .tier0_view import LINE_START, Rule, Status, Tier0View, always, at, stage, words_in_order

WEIGHT_FILE_RE = re.compile(r"\.(safetensors|pkl|pickle|pt|pth)$", re.IGNORECASE)


UNSAFE_WEIGHT_RE = re.compile(r"\.(pkl|pickle|pt|pth)$", re.IGNORECASE)


TEST_PATH_RE = re.compile(r"(^|/)(tests?|fixtures?|testdata)/", re.IGNORECASE)


_QUOTED = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'")


# Ruff selects pydocstyle by prefix: ``D`` for the whole family, the prefix and a
# category number for one category; category 1 is the missing-docstring rules.
PYDOCSTYLE = "D"
MISSING_DOCSTRING_CATEGORY = f"{PYDOCSTYLE}1"
PUBLIC_DOCSTRING_RULES = frozenset(
    {"ALL", "D10", PYDOCSTYLE, MISSING_DOCSTRING_CATEGORY, "D100", "D101", "D102", "D103"}
)


def mutation_testing_status(view: Tier0View) -> Status:
    """C05: a hosted job changes the source and ends when the tests do not notice.

    A tool that no hosted job starts, and a job that does not look at what survived, are
    ``check``. So is a test with such a name, which may test a mutation of data.
    """
    return stage(
        view,
        "C",
        lambda: python_mutation_tests(view) or rust_mutation_tests(view),
        True,
        "check" if names_mutation_tests(view) else "gap",
    )


def arm_lane_status(view: Tier0View) -> Status:
    """C26: a workflow runs on an ARM64 Linux runner.

    The architecture's name alone is ``check``: a wheel that is only cross-built on
    another machine names it too.
    """
    return stage(
        view,
        "C",
        lambda: view.has(ARM_RUNNER, view.wf),
        True,
        "check" if view.has(r"aarch64|arm64", view.wf) else "gap",
    )


def lean(view: Tier0View) -> Status:
    """C11: Lean proofs that a hosted job builds, mandatory under the uniform flagship standard.

    Stricter than the reviewed checker, which took a file of the project for its proofs.
    """
    status = lean_proofs(view).status
    return stage(view, "C", lambda: status == "y", True, status)


def _script_calls_griffe_breaking(src: str) -> bool:
    """Return True iff ``src`` parses as Python, imports ``griffe``, and calls ``find_breaking_changes(...)``."""
    try:
        tree = parse_python(src)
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
    """C08: accept ``griffe check`` or a Python script that CI starts and that calls ``find_breaking_changes``."""
    if view.has(words_in_order(r"griffe\b", "check")):
        return True
    # build_view keeps only tools/*.py and scripts/*.py, the checker's tool-script pattern.
    gates = [
        path
        for path, source in view.tool_scripts.items()
        if "find_breaking_changes" in source and _script_calls_griffe_breaking(source)
    ]
    runs = hosted_commands(view) if gates else ""
    return any(run_invokes_python_script(runs, path) for path in gates)


def has_rust_api_break_gate(view: Tier0View) -> bool:
    """C08: accept ``cargo semver-checks``."""
    return view.has(r"cargo[- ]semver-checks")


def public_api_status(view: Tier0View) -> Status:
    """C08: a gate for each public interface that others can install.

    That is a Python package, a library crate that Cargo may publish and a package that npm
    would publish. Nobody outside imports the tools of a repository, so the row does not apply
    where there is no package of any language. Another package than these is ``check``. Whether
    the npm package has its gate is asked for each language, beside this rule.
    """
    package, crate = has_python_package(view), publishes_a_library(view.committed)
    python = package or not crate

    def gated() -> bool:
        return (not python or has_python_api_break_gate(view)) and (
            not crate or has_rust_api_break_gate(view)
        )

    published = package or crate or publishes_an_npm_library(view.committed)
    applies = published or could_hold_a_package(view.committed)
    return stage(view, "C", gated, applies, "gap" if published else "check")


def trained_weights_status(view: Tier0View) -> Status:
    """C48: no unsafe pickle/PyTorch weights in releases; signed safetensors; test fixtures emit ``check``."""
    if not view.implemented:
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


_DOCSTRING_RULE = re.compile(r"DOC[0-9]+")


def _breaks_docstring_rules(codes: object) -> bool:
    """Recognise the list of pydoclint rules that one definition breaks."""
    return isinstance(codes, list) and all(
        isinstance(code, str) and _DOCSTRING_RULE.fullmatch(code) for code in codes
    )


def _is_docstring_record(text: str) -> bool:
    """Recognise a ceiling for each pydoclint rule, or the rules that each definition breaks."""
    try:
        record = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return False
    match record:
        case {"ceilings": dict(ceilings)}:
            return all(
                _DOCSTRING_RULE.fullmatch(code) and type(limit) is int and limit >= 0
                for code, limit in ceilings.items()
            )
        case {"findings": dict(files)}:
            return all(
                isinstance(table, dict) and all(map(_breaks_docstring_rules, table.values()))
                for table in files.values()
            )
    return False


def _visitor_budget(tree: ast.Module, view: Tier0View) -> bool:
    """Recognise a committed budget and a pydoclint visitor used to collect findings."""
    budget = "tools/docstring_budget.toml"
    if budget not in view.committed.files or not any(
        isinstance(node, ast.Constant) and node.value == budget for node in ast.walk(tree)
    ):
        return False
    if not _is_docstring_record(view.committed.show(budget)):
        return False
    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        factories: set[str] = set()
        instances: set[str] = set()
        visited: set[str] = set()
        findings: set[str] = set()
        for node in ast.walk(function):
            match node:
                case ast.Assign(
                    targets=[ast.Name(id=name)],
                    value=ast.Attribute(
                        value=ast.Call(
                            func=ast.Name(id="import_module"),
                            args=[ast.Constant(value="pydoclint.visitor")],
                        ),
                        attr="Visitor",
                    ),
                ):
                    factories.add(name)
                case ast.Assign(
                    targets=[ast.Name(id=name)], value=ast.Call(func=ast.Name(id=ctor))
                ) if ctor in factories:
                    instances.add(name)
                case ast.Call(func=ast.Attribute(value=ast.Name(id=name), attr="visit"), args=[_]):
                    visited.add(name)
                case ast.Attribute(value=ast.Name(id=name), attr="violations", ctx=ast.Load()):
                    findings.add(name)
        if instances & visited & findings:
            return True
    return False


def _runs_pydoclint(view: Tier0View) -> bool:
    """Recognise a command that CI starts, or a Python gate that runs pydoclint."""
    runs = hosted_commands(view)
    direct = re.compile(
        r"(?m)^[ \t]*(?:uv run )?(?:[\w./-]+/)?pydoclint"
        r"(?=[ \t]+[^\s#=])(?![^\n]*(?:--(?:help|version|exit-zero)\b|[|;&]))"
    )
    # A sign of the shell between quotes is only text: --exclude='a|b'.
    if direct.search(_QUOTED.sub(lambda part: re.sub(r"[|;&]", "?", part[0]), runs)):
        return True
    gates = {path: text for path, text in view.tool_scripts.items() if "pydoclint" in text}
    for path, source in gates.items():
        module = re.escape(path[:-3].replace("/", "."))
        invocation = re.compile(
            rf"(?m)^[ \t]*(?:uv run )?(?:[\w./-]+/)?python[0-9.]*[ \t]+-m[ \t]+{module}"
            r"(?:[ \t]+--base[ \t=][\w\"\'${}./~^@-]+)?[ \t]*(?:#.*)?$"
        )
        if not (invocation.search(runs) or run_invokes_python_script(runs, path)):
            continue
        try:
            tree = parse_python(source)
        except SyntaxError:
            continue
        if _visitor_budget(tree, view):
            return True
    return False


def has_docstring_enforcement(view: Tier0View) -> bool:
    """C23 requires NumPy Ruff D coverage and a committed pydoclint CI step."""
    try:
        tool = tomllib.loads(view.pyproject).get("tool", {})
    except tomllib.TOMLDecodeError:
        return False
    if not isinstance(tool, dict) or not isinstance(ruff := tool.get("ruff"), dict):
        return False
    lint = ruff.get("lint", ruff)
    if not isinstance(lint, dict):
        return False
    style = lint.get("pydocstyle")
    if not isinstance(style, dict) or style.get("convention") != "numpy":
        return False
    selected: set[str] = set()
    ignored: set[str] = set()
    for key, target in (
        ("select", selected),
        ("extend-select", selected),
        ("ignore", ignored),
        ("extend-ignore", ignored),
    ):
        values = lint.get(key, ruff.get(key, []))
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return False
        target.update(values)
    for key in ("per-file-ignores", "extend-per-file-ignores"):
        overrides = lint.get(key, ruff.get(key, {}))
        if not isinstance(overrides, dict):
            return False
        for pattern, rules in overrides.items():
            if not isinstance(rules, list) or not all(isinstance(v, str) for v in rules):
                return False
            if not pattern.startswith(("tests/", "tools/", "docs/")):
                ignored.update(rules)
    return (
        bool({PYDOCSTYLE, "ALL"} & selected)
        and not (PUBLIC_DOCSTRING_RULES & ignored)
        and _runs_pydoclint(view)
    )


def _c(
    ok: Callable[[Tier0View], bool],
    applies: Callable[[Tier0View], bool] = always,
    absent: Status = "gap",
) -> Rule:
    """Return the rule of a core row."""
    return at("C", ok, applies, absent)


def has_python_package(view: Tier0View) -> bool:
    """Return whether the repository builds a Python package, however it declares one."""
    return (
        view.project
        or view.has(r"^\[build-system\]", view.pyproject)
        or view.file(r"^setup\.py$")
        or view.has(r"^\[metadata\]", view.committed.show("setup.cfg"))
    )


def _may_be_undeclared(view: Tier0View) -> bool:
    """Return whether the repository may hold a package that its own files do not declare.

    Beside a ``pyproject.toml``, which then only configures tools, a package of any language
    leaves the question open.
    """
    return could_hold_a_python_package(view.committed) or (
        bool(view.pyproject) and could_hold_a_package(view.committed)
    )


def package_notes(view: Tier0View, statuses: Mapping[str, str]) -> dict[str, str]:
    """Return why the rows about a package do not apply, where there is none.

    Parameters
    ----------
    view : Tier0View
        The repository.
    statuses : Mapping[str, str]
        Row id to status, before an owner decision takes a row out.

    Returns
    -------
    dict[str, str]
        The reason for each of these rows that is ``n/a``. A package that is added later
        changes the answer by itself.
    """
    rows = [row_id for row_id in ("C01", "C08", "C46", "C47") if statuses[row_id] == "n/a"]
    return dict.fromkeys(rows, NO_PACKAGE) if not could_hold_a_package(view.committed) else {}


def _packaged(ok: Callable[[Tier0View], bool]) -> Rule:
    """Return the rule of a row about a Python package's own files.

    Without a declared package the row is ``check`` while there could be one, and otherwise
    it does not apply.
    """

    def check(view: Tier0View) -> Status:
        package = has_python_package(view)
        applies = package or _may_be_undeclared(view)
        return stage(view, "C", lambda: ok(view), applies, "gap" if package else "check")

    return check


PYTHON_TOOLS: Mapping[str, Callable[[Tier0View], bool]] = {
    "C18": lambda view: (
        view.has(r"import-linter|importlinter|lint-imports") or view.file(r"^\.importlinter$")
    ),
    "C19": lambda view: runs_program(view, "deptry"),
    "C21": lambda view: view.has(r"pytest-randomly"),
    "C22": lambda view: view.has(r"\bxenon\b\s+--|radon cc|\"C90\"|\"C901\""),
    "C23": has_docstring_enforcement,
    "C24": lambda view: runs_program(view, "vulture"),
    "C29": lambda view: view.has(WARNINGS_ARE_ERRORS),
    "C32": lambda view: view.tree(r"RuleBasedStateMachine", "tests"),
    "C34": lambda view: view.has(r"syrupy|approvaltests|pytest-regressions|inline-snapshot"),
}
"""The markers for Python of the rows that other tools meet for other languages."""


C_ROWS: tuple[tuple[str, Rule], ...] = (
    ("C01", _packaged(lambda view: view.project and view.file(r"py\.typed$"))),
    (
        "C02",
        _c(
            lambda view: python_property_tests(view) or rust_property_tests(view),
        ),
    ),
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
    ("C05", mutation_testing_status),
    (
        "C06",
        _c(benchmarks),
    ),
    ("C07", _c(lambda view: view.has(r"doctest-modules|doctest-glob|--doctest|xdoctest|sybil"))),
    ("C08", public_api_status),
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
        _c(
            lambda view: view.has(r"(?<![\d.])3\.1[3-6]t\b|free-?threaded", view.wf),
            lambda view: view.native,
        ),
    ),
    ("C16", _c(docker, absent="check")),
    (
        "C17",
        _c(
            lambda view: view.has(r"codspeed|bencherdev/|\bbencher run\b", view.wf),
            benchmarks,
            absent="owner",
        ),
    ),
    ("C18", _c(PYTHON_TOOLS["C18"])),
    ("C19", _c(PYTHON_TOOLS["C19"])),
    ("C20", _c(tests_the_lowest_versions)),
    ("C21", _c(PYTHON_TOOLS["C21"])),
    ("C22", _c(PYTHON_TOOLS["C22"])),
    ("C23", _c(PYTHON_TOOLS["C23"])),
    ("C24", _c(PYTHON_TOOLS["C24"])),
    ("C25", _c(lambda view: runs_program(view, "(?:based)?pyright"))),
    ("C26", arm_lane_status),
    ("C27", _c(lambda view: view.has(NEXT_PYTHON, view.wf))),
    (
        "C28",
        _c(
            lambda view: view.has(
                r"canary|upgrade-deps|latest-deps|--resolution[= ]highest", view.wf
            )
        ),
    ),
    ("C29", _c(PYTHON_TOOLS["C29"])),
    ("C30", _c(executes_notebooks, notebooks)),
    ("C31", _c(lambda view: view.has(r"\bpint\b|astropy\.units|\bunyt\b"), absent="check")),
    ("C32", _c(PYTHON_TOOLS["C32"], absent="check")),
    ("C33", _c(lambda view: view.has(r"(?-i:typeguard)|beartype"))),
    ("C34", _c(PYTHON_TOOLS["C34"], absent="check")),
    ("C35", _c(lambda view: view.has(SANITIZER), lambda view: view.native)),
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
            runs_minimum_rust,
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
            lambda view: view.has(words_in_order("clippy", r"(-D\s*warnings|--deny\s*warnings)")),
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
        _packaged(
            lambda view: (
                view.has(LINE_START + r"license\s*=", view.pyproject)
                and view.has(LINE_START + r"license-files\s*=", view.pyproject)
            )
        ),
    ),
    ("C47", _packaged(lambda view: view.file(r"(^|/)pylock[^/]*\.toml$"))),
    ("C48", trained_weights_status),
    (
        "C49",
        # ``scipy.constants`` carries whichever edition the installed version has. The
        # title of the standard in a list of claims says nothing about the code.
        _c(
            lambda view: view.in_source(r"codata[^0-9]{0,30}2022|2022[ -]codata"),
            absent="check",
        ),
    ),
    ("C50", _c(measured_uncertainty, benchmarks, absent="check")),
)
