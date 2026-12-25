# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — core rows of a repository in several languages
"""Evaluate the core rows and name the languages that they have no answer for.

The marker of many core rows knows one or two languages. The reviewed checker started
these rows only at a ``[project]`` table, where Python is certain. Here first-party source
in any registered language starts them too, and :func:`source_status` keeps a marker from
answering for a language that it does not know. A repository with the table keeps every
answer of the checker; :func:`unjudged_languages` says which of its languages a row leaves
out, so that a met row never reads as proof for them. The module stays AGPL-3.0-or-later
like the rows, by the rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

from .language_capabilities import LanguageName
from .tier0_core_evidence import (
    python_mutation_tests,
    python_property_tests,
    rust_mutation_tests,
    rust_property_tests,
)
from .tier0_rules_c import C_ROWS, has_python_api_break_gate
from .tier0_view import Rule, Status, Tier0View

PYTHON_PRACTICES = frozenset({"C15", "C25", "C27", "C33"})
"""Rows whose practice has no meaning without Python code."""

PYTHON_MARKERS = frozenset(
    {
        "C01",
        "C07",
        "C18",
        "C19",
        "C20",
        "C21",
        "C22",
        "C23",
        "C24",
        "C29",
        "C31",
        "C32",
        "C34",
    }
)
"""Rows whose practice fits every language while their marker knows only Python."""

LANGUAGE_MARKERS: Mapping[str, Mapping[LanguageName, Callable[[Tier0View], bool]]] = {
    "C02": {
        "python": python_property_tests,
        "rust": rust_property_tests,
    },
    "C05": {
        "python": python_mutation_tests,
        "rust": rust_mutation_tests,
    },
    "C08": {
        "python": has_python_api_break_gate,
        "rust": lambda view: view.has(r"cargo[- ]semver-checks"),
    },
}
"""Rows whose marker knows Python and Rust, each language with its own part of the marker."""

_PACKAGE_ROW = "C01"
"""The row about the Python package itself, which is not asked of another language."""


def answerable_languages(languages: frozenset[LanguageName]) -> frozenset[LanguageName]:
    """Return the languages of a source that the core rows have to answer for.

    Shell counts only when it is the only language, so one helper script does not hide
    the gaps of a Python or Rust repository.
    """
    return languages - {"shell"} or languages


def source_status(view: Tier0View, row_id: str, rule: Rule) -> Status:
    """Return a core row's status in a repository that has source but no ``[project]`` table.

    Parameters
    ----------
    view : Tier0View
        The repository, with first-party source.
    row_id : str
        The core row.
    rule : Rule
        The row's own rule.

    Returns
    -------
    Status
        ``n/a`` for a Python practice without Python code, ``check`` when the row's
        marker does not know one of the repository's languages, otherwise the answer of
        the marker.
    """
    languages = answerable_languages(view.languages)
    if row_id in PYTHON_PRACTICES and "python" not in languages:
        return "n/a"
    if row_id in PYTHON_MARKERS and languages != {"python"}:
        return "check"
    markers = LANGUAGE_MARKERS.get(row_id)
    if markers is None:
        return rule(view)
    if not languages <= markers.keys():
        return "check"
    if all(markers[language](view) for language in languages):
        return "y"
    status = rule(view)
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
    return {row_id: source_status(view, row_id, rule) for row_id, rule in C_ROWS}


def _left_out(view: Tier0View, row_id: str, status: str) -> frozenset[LanguageName]:
    """Return the languages of the source that one row's answer leaves out."""
    languages = answerable_languages(view.languages)
    if row_id in PYTHON_MARKERS and row_id != _PACKAGE_ROW:
        return languages - {"python"}
    markers = LANGUAGE_MARKERS.get(row_id)
    if markers is None:
        return frozenset()
    return languages - {name for name, ok in markers.items() if status != "y" or ok(view)}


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
    left_out = {
        row_id: tuple(sorted(_left_out(view, row_id, status)))
        for row_id, status in statuses.items()
        if status not in {"n/a", "pending"}
    }
    return {row_id: languages for row_id, languages in left_out.items() if languages}
