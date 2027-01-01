# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — practices of the core rows for TypeScript and JavaScript
"""Say which practices of the core rows a repository follows for TypeScript and JavaScript.

Each practice has its usual tools there, and one counts only when a hosted job starts it: as a
command, through a script of a ``package.json``, or from a script that Node runs. A tool that is
only installed or configured proves nothing. Where a tool has to be told what to refuse, its
settings have to say so.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Final
from weakref import WeakKeyDictionary

from .jcs import load_json_document
from .tier0_hosted_commands import hosted_commands
from .tier0_repository import CommittedTree
from .tier0_source import path_exclusion
from .tier0_started_programs import programs
from .tier0_view import Tier0View

_CODE: Final = ("*.ts", "*.tsx", "*.mts", "*.cts", "*.js", "*.jsx", "*.mjs", "*.cjs")
_VERSION: Final = re.compile(r"(?<=.)@[^/]*$")
_ENDING: Final = re.compile(r"\.[cm]?js$")

_RUNS_TESTS: Final = frozenset({"ava", "jest", "mocha", "playwright", "tap", "vitest"})
_NODE_RUNS_TESTS: Final = r"\bnode\b[^\n]*[ \t]--test(?![\w-])"
_NODE_SHUFFLES: Final = r"\bnode\b[^\n]*[ \t]--test-random(?:ize|-seed)\b"

_NAMES: Final[Mapping[str, str]] = {
    "@arethetypeswrong/cli": "attw",
    "@biomejs/biome": "biome",
    "@microsoft/api-extractor": "api-extractor",
    "@stryker-mutator/core": "stryker",
    "dependency-cruiser": "depcruise",
}
"""The program of a package that has another name."""

_AS_ERROR: Final = r"[\"']?\s*:\s*\[?\s*(?:[\"']error[\"']|2\b)"
_ESLINT_SETTINGS: Final = re.compile(
    r"(?:^|/)(?:eslint\.config\.[cm]?[jt]s|\.eslintrc(?:\.\w+)?)$"
)
_BIOME_SETTINGS: Final = re.compile(r"(?:^|/)biome\.jsonc?$")
_TYPEDOC_SETTINGS: Final = re.compile(r"(?:^|/)typedoc(?:\.config)?\.(?:[cm]?js|jsonc?)$")
_RUNNER_SETTINGS: Final = re.compile(
    r"(?:^|/)(?:vite|vitest|jest)(?:\.[\w-]+)?\.(?:config|workspace)(?:\.[\w-]+)?\.(?:[cm]?[jt]s|json)$"
    r"|(?:^|/)vitest\.[\w.-]+\.[cm]?[jt]s$"
)
_LINES_OF_REMARKS: Final = re.compile(r"(?m)^[ \t]*(?://|\*|/\*).*$")

_STATED: WeakKeyDictionary[Tier0View, frozenset[str]] = WeakKeyDictionary()
"""The programs that the hosted jobs of each view start, for as long as somebody holds it."""


def _tools(view: Tier0View) -> frozenset[str]:
    """Return the programs that the hosted jobs start, and the packages that a script uses."""
    if view not in _STATED:
        _STATED[view] = frozenset(_started(view))
    return _STATED[view]


def _started(view: Tier0View) -> Iterator[str]:
    """Yield what :func:`_tools` keeps: no version, no folder, and one name for each tool."""
    for word in programs(hosted_commands(view)):
        bare = _VERSION.sub("", word)
        yield _NAMES.get(bare, _ENDING.sub("", posixpath.basename(bare)))


def _settings(view: Tier0View, named: re.Pattern[str]) -> Iterator[str]:
    """Yield the settings of a tool without the lines that are only a remark."""
    for path in view.committed.files:
        if named.search(path) and path_exclusion(path) is None:
            yield _LINES_OF_REMARKS.sub("", view.committed.show(path))


def _says(texts: Iterable[str], *patterns: str) -> bool:
    """Return whether one of the texts holds every pattern."""
    return any(all(re.search(pattern, text) for pattern in patterns) for text in texts)


def _runs(view: Tier0View, tool: str, option: str) -> bool:
    """Return whether a hosted job starts a tool with an option."""
    return tool in _tools(view) and bool(
        re.search(rf"\b{tool}\b[^\n;&|]*[ \t]{option}", hosted_commands(view))
    )


def _tests_hold(view: Tier0View, pattern: str) -> bool:
    """Return whether a hosted job runs tests, and the code holds what they have to use."""
    runs = not _RUNS_TESTS.isdisjoint(_tools(view)) or bool(
        re.search(_NODE_RUNS_TESTS, hosted_commands(view))
    )
    return runs and view.tree(pattern, *_CODE)


def _starts(*names: str) -> Callable[[Tier0View], bool]:
    """Return the marker of a practice that one of some programs is enough for."""
    return lambda view: not _tools(view).isdisjoint(names)


def _refuses_by_eslint(view: Tier0View, rule: str) -> bool:
    """Return whether ESLint runs and its settings make a rule an error."""
    return "eslint" in _tools(view) and _says(_settings(view, _ESLINT_SETTINGS), rule)


def _checks_the_interface(view: Tier0View) -> bool:
    """C08: API Extractor that may not write its report, publint or Are The Types Wrong."""
    return _starts("attw", "publint")(view) or (
        "api-extractor" in _tools(view) and not _runs(view, "api-extractor", r"(?:--local|-l)\b")
    )


def _has_layers(view: Tier0View) -> bool:
    """C18: dependency-cruiser, or the rules of eslint-plugin-boundaries."""
    return "depcruise" in _tools(view) or _refuses_by_eslint(
        view, rf"[\"']boundaries/[\w-]+{_AS_ERROR}"
    )


def _shuffles_tests(view: Tier0View) -> bool:
    """C21: Vitest, Jest or the runner of Node in a random order."""
    settings = [*_settings(view, _RUNNER_SETTINGS)]
    return (
        _runs(view, "vitest", r"--sequence\.shuffle(?!=false)")
        or _runs(view, "jest", r"--randomize\b")
        or bool(re.search(_NODE_SHUFFLES, hosted_commands(view)))
        or ("vitest" in _tools(view) and _says(settings, r"\bshuffle\s*:\s*(?:\{[^}]*)?\btrue\b"))
        or ("jest" in _tools(view) and _says(settings, r"\brandomize[\"']?\s*:\s*true\b"))
    )


def _limits_complexity(view: Tier0View) -> bool:
    """C22: the rule ``complexity`` of ESLint, or the one of Biome, as an error."""
    biome = r"\bnoExcessiveCognitiveComplexity\"\s*:\s*(?:\{[^{}]*\"level\"\s*:\s*)?\""
    level = "(?:error|warn)" if _runs(view, "biome", r"--error-on-warnings\b") else "error"
    return _refuses_by_eslint(
        view, rf"(?<![\w-])(?:sonarjs/cognitive-)?complexity{_AS_ERROR}"
    ) or ("biome" in _tools(view) and _says(_settings(view, _BIOME_SETTINGS), biome + level))


def _asks_for_documentation(view: Tier0View) -> bool:
    """C23: eslint-plugin-jsdoc, or TypeDoc that ends with an error for a missing text."""
    return _refuses_by_eslint(
        view, rf"\bjsdoc/require-jsdoc{_AS_ERROR}|[\"']flat/[\w-]+-error[\"']"
    ) or (
        "typedoc" in _tools(view)
        and _says(
            _settings(view, _TYPEDOC_SETTINGS),
            r"\bnotDocumented[\"']?\s*:\s*true\b",
            r"\btreat(?:Validation)?WarningsAsErrors[\"']?\s*:\s*true\b",
        )
    )


JAVASCRIPT_MARKERS: Final[Mapping[str, Callable[[Tier0View], bool]]] = {
    "C02": lambda view: _tests_hold(view, r"[\"'](@fast-check/[a-z-]+|fast-check)[\"']"),
    "C05": lambda view: _runs(view, "stryker", r"run\b"),
    "C08": _checks_the_interface,
    "C18": _has_layers,
    "C19": _starts("depcheck", "knip"),
    "C21": _shuffles_tests,
    "C22": _limits_complexity,
    "C23": _asks_for_documentation,
    "C24": _starts("knip", "ts-prune"),
    "C29": lambda view: (
        _runs(view, "eslint", r"--max-warnings(?:=|[ \t]+)[\"']?0\b")
        or _runs(view, "biome", r"--error-on-warnings\b")
    ),
    "C32": lambda view: _tests_hold(view, r"\b(asyncModelRun|modelRun|scheduledModelRun)\("),
    "C34": lambda view: _tests_hold(
        view, r"\b(toMatch(Aria|File|Inline)?Snapshot|toHaveScreenshot|assert\.snapshot)\("
    ),
}
"""What meets a row for TypeScript and JavaScript."""

NO_USUAL_TOOL: Final = frozenset({"C07", "C20", "C31"})
"""Rows whose practice has no usual tool for these languages."""

LEFT_UNJUDGED: Final = (
    "no usual tool for TypeScript or JavaScript is known for this practice, so the row says "
    "nothing about them"
)
"""The note on such a row, for the reader of the result."""


def publishes_an_npm_library(committed: CommittedTree) -> bool:
    """Return whether npm would publish a package that others can import.

    Parameters
    ----------
    committed : CommittedTree
        The repository.

    Returns
    -------
    bool
        True when a first-party ``package.json`` has a name and a version and is not private.
        An extension of an editor is installed there and not imported, so it does not count.
        A file that is not well-formed may state one, so it counts.
    """
    return any(
        _states_a_library(committed.show(path))
        for path in committed.files
        if posixpath.basename(path) == "package.json"
        and not path.startswith(".github/")
        and path_exclusion(path) is None
    )


def _states_a_library(text: str) -> bool:
    """Return whether one manifest states such a package."""
    try:
        manifest = load_json_document(text.encode(), label="package.json")
    except ValueError:
        return True
    match manifest:
        case {"private": True} | {"engines": {"vscode": _}}:
            return False
        case {"name": str(), "version": str()}:
            return True
    return False
