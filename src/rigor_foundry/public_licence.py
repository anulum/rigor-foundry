# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — public staging of a project under its own licence
"""Decide whether the documents of a project under its own licence may be public.

A licence that SPDX does not list is named ``LicenseRef-`` and a word of the project's
choice. The addendum generator keeps such a project in private staging. The one
exception is a project whose repository is public already: a settings snapshot of the
same repository and commit has to say so, and the text of the licence has to be in the
commit. The documents then name the licence, and the README may not call the project
open source.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Final

from .conformance import (
    STANDARDS_MARKERS,
    brand_position,
    licence_text,
    marked_readme,
    own_licences,
    readme_prefix,
)
from .settings_snapshot import snapshot_fields
from .toml_documents import parse_toml

_OWN: Final = re.compile(r"LicenseRef-[A-Za-z0-9.-]+")
_GENERATED: Final = re.compile(
    r"<!-- begin generated standards -->.*?<!-- end generated standards -->", re.DOTALL
)
_OPEN_SOURCE: Final = re.compile(
    r"\b(?:is|are) (?:(?:an?|fully|completely|now|free and) )*open[ -]?source\b"
    r"|(?<!not )(?<!not an )\bopen[ -]?source "
    r"(?:licen[cs]e|library|package|product|project|repository|software|tool)s?\b",
    re.IGNORECASE,
)
_OPEN_TOPICS: Final = frozenset({"open-source", "opensource"})


def declared_licence_texts(manifest: bytes, *, table: str = "project") -> frozenset[str]:
    """Return the paths of the licence texts that a committed manifest asks for.

    Parameters
    ----------
    manifest : bytes
        The committed project or package manifest.
    table : str, default='project'
        The manifest table containing the licence expression.

    Returns
    -------
    frozenset[str]
        One path for each ``LicenseRef-`` licence. None for a malformed file or
        identifier, which the generator refuses when it reads it.
    """
    try:
        expression = parse_toml(manifest.decode())[table]["license"]
    except (ValueError, KeyError, TypeError):
        return frozenset()
    if not isinstance(expression, str):
        return frozenset()
    return frozenset(
        licence_text(name) for name in own_licences(expression) if _OWN.fullmatch(name)
    )


def captured_visibility(snapshot: object, *, repository: str, revision: str) -> object:
    """Return who can see a repository, from a snapshot of exactly this commit.

    Parameters
    ----------
    snapshot : object
        The parsed settings snapshot.
    repository : str
        The GitHub repository as ``owner/name``.
    revision : str
        The full commit ID.

    Returns
    -------
    object
        The captured value, such as ``public``, or ``None`` when the snapshot does
        not hold one.

    Raises
    ------
    ValueError
        When the snapshot is malformed, does not name its repository and commit, or
        names others.
    """
    fields, source = snapshot_fields(snapshot)
    if source is None:
        raise ValueError("the settings snapshot does not name its repository and commit")
    if (source.repository, source.revision) != (repository, revision):
        raise ValueError("the settings snapshot is of another repository or commit")
    remote = fields.get("remote")
    return remote.get("visibility") if isinstance(remote, dict) else None


def require_public_licence(
    licences: Iterable[str], visibility: object, blobs: Mapping[str, bytes]
) -> None:
    """Refuse to stage a project under its own licence unless it is public with its text.

    Parameters
    ----------
    licences : Iterable[str]
        The project's ``LicenseRef-`` licences.
    visibility : object
        The captured visibility; ``None`` when there is no snapshot.
    blobs : Mapping[str, bytes]
        The committed files, by path.

    Raises
    ------
    ValueError
        When the repository is not captured as public, or a licence has no text.
    """
    if visibility != "public":
        raise ValueError(
            "a LicenseRef licence requires private staging, unless a settings snapshot "
            "says that the repository is public"
        )
    for name in licences:
        if not blobs.get(licence_text(name), b"").strip():
            raise ValueError(f"the licence {name} has no committed text {licence_text(name)}")


def refuse_open_source_claims(readme: str, topics: Iterable[str]) -> None:
    """Refuse documents that call a project under its own licence open source.

    The plain statements are found, such as "is open source" and "an open-source
    project". A negated one passes, and so does the "open-source core" of another
    project. The generated standards section is left out, because it holds official
    names. A reviewer still has to read the README.

    Parameters
    ----------
    readme : str
        The source README.
    topics : Iterable[str]
        The topics of the claims.

    Raises
    ------
    ValueError
        When the README or a topic says it.
    """
    readme = marked_readme(readme)
    if STANDARDS_MARKERS[0] in readme:
        start, markers = brand_position(readme)
        prose = readme_prefix(readme, start, *markers) + readme[start:]
    else:
        prose = _GENERATED.sub("", readme)
    text = " ".join(re.sub(r"[*_`]+", "", prose).split())
    found = _OPEN_SOURCE.search(text)
    if found:
        raise ValueError(f"the README calls the project open source: {found.group()!r}")
    if _OPEN_TOPICS & set(topics):
        raise ValueError("a topic calls the project open source")
