# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — core rows of a repository in several languages
"""Evaluate the core rows and name the languages that they have no answer for.

The marker of many core rows knows one or two languages. The reviewed checker started
these rows only at a ``[project]`` table, where Python is certain. Here first-party source
in any registered language starts them too, and no marker answers for a language that it
does not know. A repository with the table keeps every answer of the checker.
:func:`unjudged_languages` says which of its languages a row leaves out, so that a met row
never reads as proof for them. :func:`out_of_scope_languages` says of which one the
practice is not asked, with the reason. The module stays AGPL-3.0-or-later like the rows,
by the rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final

from .language_capabilities import LanguageName
from .tier0_core_evidence import (
    python_mutation_tests,
    python_property_tests,
    rust_mutation_tests,
    rust_property_tests,
)
from .tier0_javascript import (
    JAVASCRIPT_MARKERS,
    LEFT_UNJUDGED,
    NO_USUAL_TOOL,
    publishes_an_npm_library,
)
from .tier0_lean import LeanProofs, lean_proofs
from .tier0_published_crates import publishes_a_library
from .tier0_rules_c import (
    C_ROWS,
    PYTHON_TOOLS,
    has_python_api_break_gate,
    has_python_package,
    has_rust_api_break_gate,
)
from .tier0_view import Rule, Status, Tier0View

PYTHON_PRACTICES = frozenset({"C15", "C25", "C27", "C33"})
"""Rows whose practice has no meaning without Python code."""

PYTHON_MARKERS = frozenset({"C07", "C20", "C31"})
"""Rows whose practice fits every language while their marker knows only Python."""

_JAVASCRIPT_FAMILY: Final[tuple[LanguageName, ...]] = ("javascript", "typescript")

_PYTHON_AND_RUST: Mapping[str, Mapping[LanguageName, Callable[[Tier0View], bool]]] = {
    "C02": {"python": python_property_tests, "rust": rust_property_tests},
    "C05": {"python": python_mutation_tests, "rust": rust_mutation_tests},
    "C08": {"python": has_python_api_break_gate, "rust": has_rust_api_break_gate},
    **{row_id: {"python": marker} for row_id, marker in PYTHON_TOOLS.items()},
}

LANGUAGE_MARKERS: Mapping[str, Mapping[LanguageName, Callable[[Tier0View], bool]]] = {
    row_id: {**markers, **dict.fromkeys(_JAVASCRIPT_FAMILY, JAVASCRIPT_MARKERS[row_id])}
    for row_id, markers in _PYTHON_AND_RUST.items()
}
"""Rows whose marker knows several languages, each language with its own part of the marker."""


LEAN_MARKERS: Final[Mapping[str, Callable[[LeanProofs], bool]]] = {
    "C05": lambda proofs: proofs.definitions_tested,
    "C07": lambda proofs: proofs.examples and proofs.warnings_end_it,
    "C23": lambda proofs: proofs.documented and proofs.warnings_end_it,
    "C24": lambda proofs: proofs.warnings_end_it,
    "C29": lambda proofs: proofs.warnings_end_it,
}
"""What meets a row for Lean: a job that changes the definitions, or the compiler itself, which
warns about an unused name, an open proof and, when its linter is on, a missing docstring."""

NOT_ASKED_OF_PROOFS: Final[Mapping[str, str]] = {
    "C02": "a theorem speaks about every input",
    "C05": "the proofs define nothing of their own, and a changed proof still proves the same",
    "C08": "nobody outside the repository imports its proofs",
    "C18": "the kernel checks each proof, whatever its file imports",
    "C19": "Lake takes an import from the packages of its manifest and not from the machine",
    "C20": "Lake knows no range of versions, so a dependency has no lowest one",
    "C21": "a build has no order of tests",
    "C22": "the kernel checks a proof, whatever its length",
    "C31": "a unit is checked where a program takes a value",
    "C32": "a theorem speaks about every input",
    "C34": "a proof writes no report",
}
"""Rows whose practice has no meaning for proofs beside a program, each with the reason."""

NEEDS_PROOFS: Final = frozenset({"C02", "C05", "C32"})
"""Rows that proofs answer only when a hosted job refuses an open one."""

NOT_ASKED_WITHOUT_USERS: Final[Mapping[LanguageName, str]] = {
    "python": "no package holds the Python code, so nobody outside imports it",
    "rust": "no crate is a library that Cargo may publish",
    **dict.fromkeys(_JAVASCRIPT_FAMILY, "npm would publish no package that others can import"),
}
"""Why C08 is not asked of code whose interface nobody outside the repository can use."""


def answerable_languages(languages: frozenset[LanguageName]) -> frozenset[LanguageName]:
    """Return the languages of a source that the core rows have to answer for.

    Shell counts only when it is the only language, so one helper script does not hide
    the gaps of a Python or Rust repository.
    """
    return languages - {"shell"} or languages


@dataclass(frozen=True)
class _Scope:
    """Which languages of one repository a core row asks for; its proofs are read once."""

    view: Tier0View

    @cached_property
    def proofs(self) -> LeanProofs:
        """Return what the repository's Lean sources hold and what its jobs do with them."""
        return lean_proofs(self.view)

    @cached_property
    def proofs_beside_a_program(self) -> bool:
        """Return whether there is Lean beside another language.

        A repository that is written in Lean alone has programs in it, and no row was
        thought through for them.
        """
        languages = answerable_languages(self.view.languages)
        return "lean" in languages and languages != {"lean"}

    @cached_property
    def without_users(self) -> dict[LanguageName, str]:
        """Return why nobody outside uses the interface of a language, for each such one."""
        used = {
            "python": has_python_package(self.view),
            "rust": publishes_a_library(self.view.committed),
            **dict.fromkeys(_JAVASCRIPT_FAMILY, publishes_an_npm_library(self.view.committed)),
        }
        return {
            name: reason
            for name, reason in NOT_ASKED_WITHOUT_USERS.items()
            if name in self.view.languages and not used[name]
        }

    def not_asked(self, row_id: str) -> dict[LanguageName, str]:
        """Return why a row is not asked of a language of the source, for each such one."""
        reasons = dict(self.without_users) if row_id == "C08" else {}
        if (
            self.proofs_beside_a_program
            and row_id in NOT_ASKED_OF_PROOFS
            and (row_id not in NEEDS_PROOFS or self.proofs.status == "y")
            and not (row_id == "C05" and self.proofs.definitions)
        ):
            reasons["lean"] = NOT_ASKED_OF_PROOFS[row_id]
        return reasons

    def asked(self, row_id: str) -> frozenset[LanguageName]:
        """Return the languages that a row still needs an answer for.

        One is not among them where the practice has no meaning for it, and Lean not where
        the compiler or the run of the proofs gives the answer.
        """
        languages = answerable_languages(self.view.languages).difference(self.not_asked(row_id))
        marker = LEAN_MARKERS.get(row_id)
        met = marker is not None and self.proofs_beside_a_program and marker(self.proofs)
        return languages - {"lean"} if met else languages


def _source_status(scope: _Scope, row_id: str, rule: Rule) -> Status:
    """Return a core row's status in a repository that has source but no ``[project]`` table.

    That is ``n/a`` for a Python practice without Python code, ``check`` when the row's
    marker does not know one of the repository's languages, otherwise the answer of the
    marker.
    """
    view, languages = scope.view, scope.asked(row_id)
    if row_id in PYTHON_PRACTICES and "python" not in languages:
        return "n/a"
    if row_id in PYTHON_MARKERS and languages != {"python"}:
        return "check"
    markers, status = LANGUAGE_MARKERS.get(row_id), rule(view)
    if markers is None or not languages or status == "n/a":
        return status
    if not languages <= markers.keys():
        return "check"
    if all(markers[language](view) for language in languages):
        return "y"
    # One language's tool closes the rule, never the row for the other language.
    return "gap" if status == "y" else status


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
    if view.project or not view.languages:
        return {row_id: rule(view) for row_id, rule in C_ROWS}
    scope = _Scope(view)
    return {row_id: _source_status(scope, row_id, rule) for row_id, rule in C_ROWS}


def _left_out(scope: _Scope, row_id: str, status: str) -> frozenset[LanguageName]:
    """Return the languages of the source that one row's answer leaves out."""
    languages = scope.asked(row_id)
    if row_id in PYTHON_MARKERS:
        return languages - {"python"}
    markers = LANGUAGE_MARKERS.get(row_id)
    if markers is None:
        return frozenset()
    return languages - {name for name, ok in markers.items() if status != "y" or ok(scope.view)}


def unjudged_languages(
    view: Tier0View, statuses: Mapping[str, str]
) -> dict[str, tuple[LanguageName, ...]]:
    """Return the languages of the source that the answers of the core rows leave out.

    Parameters
    ----------
    view : Tier0View
        The repository.
    statuses : Mapping[str, str]
        Row id to status, as the result will hold it.

    Returns
    -------
    dict[str, tuple[LanguageName, ...]]
        Row id to sorted languages, in the order of the rows, for each row that leaves one
        out. The row's marker does not know the language; or the row is met by the marker
        of another language and this one's found nothing. A row that is ``n/a`` or
        ``pending`` gives no answer and is not named.
    """
    scope = _Scope(view)
    left_out = {
        row_id: tuple(sorted(_left_out(scope, row_id, status)))
        for row_id, status in statuses.items()
        if status not in {"n/a", "pending"}
    }
    return {row_id: languages for row_id, languages in left_out.items() if languages}


def out_of_scope_languages(
    view: Tier0View, statuses: Mapping[str, str]
) -> dict[str, dict[LanguageName, str]]:
    """Return the languages of the source of which a core row's practice is not asked.

    Parameters
    ----------
    view : Tier0View
        The repository.
    statuses : Mapping[str, str]
        Row id to status, as the result will hold it.

    Returns
    -------
    dict[str, dict[LanguageName, str]]
        Row id to language and reason, in the order of the rows. That is Lean beside another
        language and, for C08, code whose interface nobody outside can use. A row that is
        ``n/a`` or ``pending`` gives no answer and is not named.
    """
    scope = _Scope(view)
    answered = (row_id for row_id, status in statuses.items() if status not in {"n/a", "pending"})
    reasons = {row_id: scope.not_asked(row_id) for row_id in answered}
    return {row_id: found for row_id, found in reasons.items() if found}


def unjudged_notes(view: Tier0View, statuses: Mapping[str, str]) -> dict[str, str]:
    """Return why some rows say nothing about TypeScript and JavaScript.

    Parameters
    ----------
    view : Tier0View
        The repository.
    statuses : Mapping[str, str]
        Row id to status, as the result will hold it.

    Returns
    -------
    dict[str, str]
        The reason for each row whose practice has no usual tool for these languages, where
        the repository has source in one of them and the row leaves it out.
    """
    left_out = unjudged_languages(view, statuses)
    return {
        row_id: LEFT_UNJUDGED
        for row_id in statuses
        if row_id in NO_USUAL_TOOL
        and not set(left_out.get(row_id, ())).isdisjoint(_JAVASCRIPT_FAMILY)
    }
