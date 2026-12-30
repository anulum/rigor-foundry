# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the generated pages of a release as the publication rows read them
"""Read the documents that the last release committed, for the rows P09 and P14.

The statement in the same commit binds every document by its digest, so a page that somebody
wrote or changed by hand is told apart from a generated one. The statement has no signature
here, and nothing is read from the network.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from typing import Final

from .conformance import GENERATOR_LINE
from .jcs import load_json_document
from .release_commit import bound_document
from .tier0_view import LINE_START, Tier0View, all_hold, when_read

_MKDOCS: Final = re.compile(r"(?:.*/)?(?:mkdocs\.ya?ml|zensical\.toml)")
_SPHINX: Final = re.compile(r"docs/(?:.+/)?conf\.py")
_FOLDER: Final = r"[ \t]*[:=][ \t]*[\"']?([^\"'\s#]+)"
_DOCS_DIR: Final = re.compile(rf"^docs_dir{_FOLDER}", re.MULTILINE)
_CUSTOM_DIR: Final = re.compile(rf"^[ \t]*custom_dir{_FOLDER}", re.MULTILINE)
_SCRIPT: Final = re.compile(
    r"<script\b(?P<attributes>[^<>]*)>(?P<block>.*?)(?:</script|\Z)", re.IGNORECASE | re.DOTALL
)
"""A script with its content. No part of a page is read twice, however many scripts it opens."""
_LINKED_DATA: Final = "application/ld+json"


def generated_practices(view: Tier0View) -> bool:
    """P09: the generator wrote ``PRACTICES.md``, and each enforced practice names its CI run.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool
        Whether the statement of the last release binds the file, the generator's line names
        the commit and the lock of that release, and every practice that the statement calls
        ``enforced in CI`` links a job of a run in the same repository.
    """
    page = bound_document(view.committed, "PRACTICES.md")
    if page is None:
        return False
    release = page.metadata
    line = GENERATOR_LINE.format(revision=release.revision, lock_digest=release.lock_digest)
    job = re.compile(
        rf"https://github\.com/{re.escape(release.repository)}"
        r"/actions/runs/[1-9][0-9]*/job/[1-9][0-9]*"
    )
    return line in page.data.decode("utf-8", errors="replace").splitlines() and all(
        job.fullmatch(practice.evidence)
        for practice in page.practices
        if practice.status == "enforced in CI"
    )


def generated_discoverability(view: Tier0View) -> bool | None:
    """P14: the topics are the generated ones, the package links both pages, a site has data.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    bool | None
        Whether all of it holds, ``None`` when the rest holds and nobody read the topics or
        no page of the documentation site shows the generated structured data.
    """
    listed = _generated(view, "discoverability.json")
    data = _generated(view, "software.jsonld")
    if not listed.get("topics") or not data:
        return False
    links = all(
        view.has(LINE_START + rf'"?{name}"?\s*=', view.pyproject)
        for name in ("Compliance", "Practices")
    )
    return all_hold(
        links,
        when_read(view.remote.topics, lambda names: sorted(names) == listed["topics"]),
        True if not view.site or data in _linked_data(view) else None,
    )


def _generated(view: Tier0View, name: str) -> dict[str, object]:
    """Return the object of a bound JSON document, empty when there is none."""
    document = bound_document(view.committed, name)
    return {} if document is None else _json_object(document.data, name)


def _json_object(data: bytes, name: str) -> dict[str, object]:
    """Return the object that ``data`` holds, empty when it holds anything else."""
    try:
        document = load_json_document(data, label=name)
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


def _site_folders(view: Tier0View) -> Iterator[str]:
    """Return the folders that a documentation site is built from.

    MkDocs and Zensical name the pages and the own templates in their configuration; the
    pages stand in ``docs`` when it names none. Sphinx has its pages beside ``conf.py``.
    """
    for path in view.committed.files:
        beside = posixpath.dirname(path)
        if _SPHINX.fullmatch(path):
            yield beside
        if _MKDOCS.fullmatch(path):
            text = view.committed.show(path)
            pages, templates = _DOCS_DIR.search(text), _CUSTOM_DIR.search(text)
            yield posixpath.normpath(posixpath.join(beside, pages[1] if pages else "docs"))
            if templates:
                yield posixpath.normpath(posixpath.join(beside, templates[1]))


def _linked_data(view: Tier0View) -> list[dict[str, object]]:
    """Return every block of linked data in the pages and templates of the site."""
    folders = tuple(f"{folder}/" for folder in _site_folders(view))
    blocks: list[dict[str, object]] = []
    for path in view.committed.grep(_LINKED_DATA.replace("+", r"\+"), ignore_case=True):
        if not path.startswith(folders) or not path.endswith((".html", ".md")):
            continue
        blocks.extend(
            _json_object(script["block"].encode(), path)
            for script in _SCRIPT.finditer(view.committed.show(path))
            if _LINKED_DATA in script["attributes"].lower()
        )
    return blocks
