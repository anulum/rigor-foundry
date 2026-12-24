# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — identity of a captured settings snapshot
"""Read which repository and commit a captured settings snapshot belongs to.

A snapshot holds the settings of a repository's GitHub mirror and the state of its
package on PyPI. The settings themselves are read by :mod:`rigor_foundry.tier0_audit`.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping
from typing import Final

from .model_primitives import require_git_object

TIER0_SNAPSHOT_SCHEMA: Final = "rigor.tier0.snapshot.v1"
"""Schema of captured mirror and PyPI facts that do not say which commit they belong to."""
TIER0_SNAPSHOT_V2_SCHEMA: Final = "rigor.tier0.snapshot.v2"
"""Schema of the same facts with the repository and the commit they were captured for."""

_GITHUB_REPOSITORY: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*/(?!\.{1,2}\Z)[A-Za-z0-9_.-]+\Z")


class Tier0AuditError(ValueError):
    """Raised when an audit input is malformed."""


@dataclasses.dataclass(frozen=True)
class SnapshotSource:
    """The repository and the commit a snapshot was captured for.

    Attributes
    ----------
    repository : str
        The GitHub repository as ``owner/name``.
    revision : str
        The full identifier of the commit.
    """

    repository: str
    revision: str


def snapshot_fields(document: object) -> tuple[Mapping[str, object], SnapshotSource | None]:
    """Return a snapshot's fields and, for the second schema, what it was captured for.

    Parameters
    ----------
    document : object
        The parsed ``rigor.tier0.snapshot.v1`` or ``rigor.tier0.snapshot.v2``
        JSON document.

    Returns
    -------
    tuple[Mapping[str, object], SnapshotSource | None]
        The document, and what it was captured for; none for the first schema.

    Raises
    ------
    Tier0AuditError
        When the document is not an object of one of these schemas, names an
        unknown field, or the second schema lacks a repository or a commit.
    """
    if not isinstance(document, dict):
        raise Tier0AuditError("the snapshot must be a JSON object")
    schema = document.get("schema_version")
    if schema not in (TIER0_SNAPSHOT_SCHEMA, TIER0_SNAPSHOT_V2_SCHEMA):
        raise Tier0AuditError(
            f"the snapshot schema must be {TIER0_SNAPSHOT_SCHEMA} or {TIER0_SNAPSHOT_V2_SCHEMA}"
        )
    named = {"repository", "revision"} if schema == TIER0_SNAPSHOT_V2_SCHEMA else set()
    unknown = set(document) - {"schema_version", "remote", "pypi_published"} - named
    if unknown:
        raise Tier0AuditError(f"the snapshot has unknown fields: {sorted(unknown)}")
    if not named:
        return document, None
    repository = document.get("repository")
    if not isinstance(repository, str) or _GITHUB_REPOSITORY.match(repository) is None:
        raise Tier0AuditError("snapshot repository must be a GitHub repository as owner/name")
    try:
        revision = require_git_object(document.get("revision"), "snapshot revision")
    except ValueError as error:
        raise Tier0AuditError(str(error)) from error
    return document, SnapshotSource(repository, revision)


def parse_snapshot_source(document: object) -> SnapshotSource | None:
    """Return the repository and the commit a captured snapshot names.

    Parameters
    ----------
    document : object
        The parsed ``rigor.tier0.snapshot.v1`` or ``rigor.tier0.snapshot.v2``
        JSON document.

    Returns
    -------
    SnapshotSource | None
        What the snapshot was captured for; none for the first schema, which
        cannot say it.
    """
    return snapshot_fields(document)[1]
