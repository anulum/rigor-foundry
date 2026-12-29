# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 publication and target rows
"""The 14 publication rows and the 7 target rows of the Tier 0 v2 profile.

Ported from the ecosystem's reviewed Tier 0 v2 checker (its publication and
target rows and the README rules behind P06, P10 and P11; sha256
``78c962c9…``). P02 also checks the repository topics required by the
profile. A publication row is ``pending`` until the
GitHub mirror is public; it then reads the mirror's captured settings, the
committed README and ``pyproject.toml``. Rows whose marker is generated output
(P08, P09, P12 and P14) are ``y`` only when a rule reads the whole marker: P09 and P14 have
one in :mod:`rigor_foundry.tier0_generated_pages`, P08 and P12 are at most ``check``.
The target rows name what later stages hold and are ``target`` for every
repository. The module stays AGPL-3.0-or-later as one of RIGOR-FOUNDRY's hybrid
modules, by the rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from typing import Final
from urllib.parse import unquote

from .tier0_generated_pages import generated_discoverability, generated_practices
from .tier0_repository import RepoKind
from .tier0_view import (
    Rule,
    Status,
    Tier0View,
    all_hold,
    always,
    at,
    stage,
    when_read,
    words_in_order,
)

SALE_NOT_STATED: Final = (
    "No repository profile states deployable_and_sellable. State it in the file that "
    "--repository-profile names."
)
RELEASED_AND_NOT_FOR_SALE: Final = (
    "The repository profile states that the software is not deployable and sellable, and the "
    "repository has a release. The profile holds no reason for that."
)

RESERVATION_HEADING = re.compile(
    r"^(#{1,6})\s++[^\n]*(text[- ]and[- ]data[- ]mining|\bTDM\b|scraping)[^\n]*$",
    re.IGNORECASE | re.MULTILINE,
)
MD_IMAGE_TARGET = re.compile(r"\]\(\s*<?([^)\s>]+)")
HTML_IMG_TAG = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
HTML_SRC = re.compile(r"\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
HTML_ALT = re.compile(r"\balt\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)

# Badges computed by a third-party verifier, which are always admitted.
THIRD_PARTY_BADGE = re.compile(
    r"^https?://("
    r"img\.shields\.io/(pypi|github|conda|codecov|librariesio|readthedocs|ossf-scorecard|pepy|zenodo)/"
    r"|(www\.)?bestpractices\.dev/projects/\d+/badge|bestpractices\.coreinfrastructure\.org/projects/\d+/badge"
    r"|api\.reuse\.software/badge/|api\.(securityscorecards|scorecard)\.dev/projects/"
    r"|github\.com/[^/]+/[^/]+/actions/workflows/[^/]+/badge\.svg|github\.com/[^/]+/[^/]+/workflows/[^/]+/badge\.svg"
    r"|zenodo\.org/badge/|archive\.softwareheritage\.org/badge/|codecov\.io/|static\.pepy\.tech/|badge\.fury\.io/"
    r"|results\.pre-commit\.ci/badge/|readthedocs\.org/projects/[^/]+/badge/|anaconda\.org/[^/]+/[^/]+/badges/"
    r")",
    re.IGNORECASE,
)

# A badge that claims conformance to a standard without a verifier behind it. The
# match ignores case; ``fair4rs`` is written in lower case only so that it does not
# read as a coded identifier.
CONFORMANCE_STANDARDS = (
    r"(?:ISO(?:[- _/]*IEC)?[- _]*\d*|SOC[- _]*2|HIPAA|GDPR|CRA|PLD|FedRAMP|PCI[- _]*DSS|"
    r"NIST(?:[- _]*SSDF)?|CMMI|DO[- _]*(?:178|330)|ASME|SLSA|FIPS|SSDF|fair4rs|OSPS)"
)
CONFORMANCE_CLAIM = (
    r"(?:compliant|certified|conformant|accredited|verified|gold|silver|level[- _]*[1-4])"
)
_CONFORMANCE_WINDOW = r"(?:[^A-Za-z0-9\n]+(?:[A-Za-z0-9]+[^A-Za-z0-9\n]+){0,4})"
UNVERIFIED_CONFORMANCE_RE = re.compile(
    rf"(?:\b{CONFORMANCE_STANDARDS}\b{_CONFORMANCE_WINDOW}\b{CONFORMANCE_CLAIM}\b"
    rf"|\b{CONFORMANCE_CLAIM}\b{_CONFORMANCE_WINDOW}\b{CONFORMANCE_STANDARDS}\b)",
    re.IGNORECASE,
)
DOCS_ALT_RE = re.compile(r"^(?:docs|documentation)\b", re.IGNORECASE)

_README_BLOCK_KEYS = ("standards:start", "standards:end", "logo-block:start", "logo-block:end")


def readme_end_order(readme: str) -> bool:
    """P10: legal sections, the generated Standards block, the logo block, then the reservation.

    Each block is bounded by one comment pair (``<!-- standards:start -->`` to
    ``<!-- standards:end -->``, ``<!-- logo-block:start -->`` to
    ``<!-- logo-block:end -->``). Only whitespace may separate the two blocks.
    After the logo block comes the text-and-data-mining reservation heading, with
    no later heading at its level or above. A heading order alone cannot tell where
    a logo block of raw HTML ends, so the comment pairs are required.

    Parameters
    ----------
    readme : str
        The committed README text.

    Returns
    -------
    bool
        Whether the README ends in that order.
    """
    found: dict[str, re.Match[str]] = {}
    for key in _README_BLOCK_KEYS:
        hits = list(re.finditer(rf"<!--\s*{re.escape(key)}\s*-->", readme))
        if len(hits) != 1:
            return False
        found[key] = hits[0]
    s0, s1, l0, l1 = (found[key] for key in _README_BLOCK_KEYS)
    if not s0.end() <= s1.start() < s1.end() <= l0.start() < l0.end() <= l1.start():
        return False
    if not re.search(r"^## Standards\s*$", readme[s0.end() : s1.start()], re.MULTILINE):
        return False
    if readme[s1.end() : l0.start()].strip():
        return False
    tail = readme[l1.end() :].lstrip("\n\r\t ")
    first = RESERVATION_HEADING.match(tail)
    if not first:
        return False
    level = len(first.group(1))
    return not re.search(rf"^#{{1,{level}}}\s", tail[first.end() :], re.MULTILINE)


def markdown_images(text: str) -> Iterator[tuple[str, str]]:
    """Yield the alternative text and the address of every Markdown image.

    Every ``![`` before one ``]`` belongs to the same image, so the text is read once.

    Parameters
    ----------
    text : str
        Markdown text.

    Yields
    ------
    tuple[str, str]
        The text between ``![`` and ``]``, and the address in the parentheses after it.
    """
    start = text.find("![")
    while start >= 0 and (end := text.find("]", start)) >= 0:
        target = MD_IMAGE_TARGET.match(text, end)
        if target:
            yield text[start + 2 : end], target.group(1)
        start = text.find("![", target.end() if target else end + 1)


def badge_entries(readme: str) -> list[tuple[str, str]]:
    """Return the ``(alt, url)`` pairs of the badge images in Markdown and HTML.

    Parameters
    ----------
    readme : str
        The committed README text.

    Returns
    -------
    list[tuple[str, str]]
        Every image whose URL names a badge, shields.io or a third-party verifier.
    """
    entries = list(markdown_images(readme))
    # Without a closing bracket after it no tag matches, and each would be read to the end.
    for tag in HTML_IMG_TAG.findall(readme[: readme.rfind(">") + 1]):
        src = HTML_SRC.search(tag)
        if not src:
            continue
        alt = HTML_ALT.search(tag)
        entries.append((alt.group(1) if alt else "", src.group(1)))
    return [
        (alt, url)
        for alt, url in entries
        if "shields.io" in url or "badge" in url.lower() or THIRD_PARTY_BADGE.match(url)
    ]


def no_unverified_conformance_badges(readme: str) -> bool:
    """P11: informational badges stay; a badge may not claim unverified conformance.

    Parameters
    ----------
    readme : str
        The committed README text.

    Returns
    -------
    bool
        Whether no badge outside the third-party verifiers claims conformance to a
        standard in its alt text or its decoded URL.
    """
    for alt, url in badge_entries(readme):
        if THIRD_PARTY_BADGE.match(url):
            continue
        decoded = unquote(url).replace("_", " ").replace("-", " ")
        if UNVERIFIED_CONFORMANCE_RE.search(alt) or UNVERIFIED_CONFORMANCE_RE.search(decoded):
            return False
    return True


def has_ci_and_docs_badges(readme: str, *, docs: bool = True) -> bool:
    """P06: a CI workflow badge and a documentation badge, in Markdown or HTML.

    Parameters
    ----------
    readme : str
        The committed README text.
    docs : bool, default=True
        Whether the documentation badge is asked for.

    Returns
    -------
    bool
        Whether every badge that is asked for is present.
    """
    badge = words_in_order("actions/workflows/", "badge", r"""[^"')\s]""")
    if not re.search(badge, readme, re.IGNORECASE):
        return False
    if not docs or re.search(r"\[!\[(?:docs|documentation)\b", readme, re.IGNORECASE):
        return True
    return any(DOCS_ALT_RE.match(alt.strip()) for alt, _url in badge_entries(readme))


def generated(view: Tier0View, letter: str, present: bool | None, applies: bool = True) -> Status:
    """Return the status of a row whose marker is generated output.

    An absent marker is a ``gap``; a present one is ``check``, and so is one that nobody
    read. Such a row never reads ``y`` here, because the rest of its marker is not read.

    Parameters
    ----------
    view : Tier0View
        The repository.
    letter : str
        The row's stage.
    present : bool | None
        Whether the generated output is present; ``None`` when nobody looked.
    applies : bool
        The row's applicability.

    Returns
    -------
    Status
        The row's status.
    """
    return stage(view, letter, lambda: False, applies, "gap" if present is False else "check")


def _has_name(names: tuple[str, ...]) -> bool:
    """Require a nonblank name for a required check or repository topic."""
    return any(name.strip() for name in names)


def _p(
    ok: Callable[[Tier0View], bool | None],
    applies: Callable[[Tier0View], bool | None] = always,
) -> Rule:
    """Return the rule of a publication row."""
    return at("P", ok, applies)


def _target(_view: Tier0View) -> Status:
    """Return ``target``: the row names what a later stage holds."""
    return "target"


def _vulnerability_handling(view: Tier0View) -> Status:
    """Return the status of P13, which applies once the software is deployable and sellable.

    The owner states that in the repository profile. Without the statement a release stands
    in for it: a repository without one does not need the row, and a released one is asked
    to state it, unless the handling is in place.
    """
    stated = view.snapshot.deployable_and_sellable
    return stage(
        view,
        "P",
        lambda: view.has(r"vuln-timeline|cra-"),
        view.released if stated is None else stated,
        "check" if stated is None else "gap",
    )


def publication_notes(view: Tier0View, statuses: Mapping[str, Status]) -> dict[str, str]:
    """Return what a reader has to know about the answer of a publication row.

    P13 has a note when nobody stated whether the software is for sale, and when a
    repository with a release is stated as not for sale: only the owner can answer the
    first, and a wrong word in the second hides a duty.

    Parameters
    ----------
    view : Tier0View
        The repository.
    statuses : Mapping[str, Status]
        Row id to status, before an owner decision takes a row out.

    Returns
    -------
    dict[str, str]
        Row id to one or two sentences, only for the rows that need them.
    """
    if statuses["P13"] == "check":  # only a missing statement leaves the answer open
        return {"P13": SALE_NOT_STATED}
    if statuses["P13"] == "n/a" and view.released:  # only a statement says no after a release
        return {"P13": RELEASED_AND_NOT_FOR_SALE}
    return {}


P_ROWS: tuple[tuple[str, Rule], ...] = (
    (
        "P01",
        _p(
            lambda view: all_hold(
                when_read(view.remote.branches, lambda names: "gh-pages" in names),
                view.remote.has_pages,
                when_read(view.remote.homepage, bool),
            )
        ),
    ),
    (
        "P02",
        _p(
            lambda view: all_hold(
                when_read(view.remote.checks, _has_name),
                when_read(view.remote.topics, _has_name),
                view.remote.secret_scanning,
                view.remote.push_protection,
                view.remote.pvr,
                view.remote.discussions,
            )
        ),
    ),
    ("P03", _p(lambda view: view.has(r"bestpractices\.dev/projects/\d+", view.readme))),
    ("P04", _p(lambda view: view.has(r"api\.reuse\.software", view.readme))),
    ("P05", _p(lambda view: view.has(r"scorecard\.dev|securityscorecards", view.readme))),
    (
        "P06",
        # Without a documentation site, by owner decision, there is nothing to link.
        _p(
            lambda view: has_ci_and_docs_badges(
                view.readme, docs=view.site or "F12" not in view.rows_taken_out
            )
        ),
    ),
    ("P07", _p(lambda view: view.has(r"softwareheritage\.org/badge|swh:1:", view.readme))),
    ("P08", lambda view: generated(view, "P", view.file(r"^COMPLIANCE\.md$"))),
    ("P09", _p(generated_practices)),
    ("P10", _p(lambda view: readme_end_order(view.readme))),
    ("P11", _p(lambda view: no_unverified_conformance_badges(view.readme))),
    (
        "P12",
        lambda view: generated(
            view,
            "P",
            view.file(r"(^|/)profile/README\.md$|^README\.md$"),
            view.committed.kind is RepoKind.PROFILE,
        ),
    ),
    ("P13", _vulnerability_handling),
    ("P14", _p(generated_discoverability)),
)

T_ROWS: tuple[tuple[str, Rule], ...] = tuple((f"T{index:02d}", _target) for index in range(1, 8))


def evaluate_publication_rows(view: Tier0View) -> dict[str, Status]:
    """Return the status of every publication row for one repository.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    dict[str, Status]
        Row id to status, in profile order.
    """
    return {row_id: rule(view) for row_id, rule in P_ROWS}


def evaluate_target_rows(view: Tier0View) -> dict[str, Status]:
    """Return the status of every target row for one repository.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    dict[str, Status]
        Row id to status, in profile order.
    """
    return {row_id: rule(view) for row_id, rule in T_ROWS}
