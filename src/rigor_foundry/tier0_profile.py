# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ratified Tier 0 v2 profile, read from its path and pinned by digest
"""Load the ratified Tier 0 v2 repository profile without bundling it.

The profile is a shared, separately licensed document. RigorFoundry never ships
a copy: the auditor reads it from the path the caller names, refuses any bytes
whose SHA-256 differs from the pinned digest, and exposes the practice rows in
profile order together with the checker status vocabulary.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Final

PINNED_PROFILE_REVISION: Final = "2026-12-10-v2"
"""Revision of the ratified profile this auditor is written against."""

PINNED_PROFILE_SHA256: Final = "a7139210fea1acf1a5e4a31af1688f906d159f727b78f3e956c30f568b411c23"
"""SHA-256 of the exact profile bytes of :data:`PINNED_PROFILE_REVISION`."""

STATUSES: Final = ("y", "gap", "pending", "n/a", "owner", "check", "target")
"""Checker statuses, in the column order of every summary."""

_ROW_ID = re.compile(r"[FCRPT][0-9]{2}\Z")
_ROW_FIELDS: Final = ("id", "practice", "stage", "phase", "applicability", "marker", "status")


class ProfileError(ValueError):
    """Raised when profile bytes are not the pinned, well-formed profile."""


@dataclass(frozen=True)
class Tier0Row:
    """One practice row of the profile."""

    row_id: str
    practice: str
    stage: str
    phase: str
    applicability: str
    marker: str
    status: str


@dataclass(frozen=True)
class Tier0Profile:
    """The pinned profile: its revision, its digest and its rows in profile order."""

    revision: str
    sha256: str
    rows: tuple[Tier0Row, ...]

    @property
    def row_ids(self) -> tuple[str, ...]:
        """Return the row identifiers in profile order."""
        return tuple(row.row_id for row in self.rows)


def _row(value: object, index: int) -> Tier0Row:
    """Validate one practice row and return it."""
    if not isinstance(value, dict):
        raise ProfileError(f"practice row {index} is not an object")
    fields: dict[str, str] = {}
    for name in _ROW_FIELDS:
        item = value.get(name)
        if not isinstance(item, str) or not item:
            raise ProfileError(f"practice row {index} lacks a non-empty string {name!r}")
        fields[name] = item
    if not _ROW_ID.match(fields["id"]):
        raise ProfileError(f"practice row {index} has a malformed id {fields['id']!r}")
    return Tier0Row(
        row_id=fields["id"],
        practice=fields["practice"],
        stage=fields["stage"],
        phase=fields["phase"],
        applicability=fields["applicability"],
        marker=fields["marker"],
        status=fields["status"],
    )


def parse_tier0_profile(
    data: bytes, *, expected_sha256: str = PINNED_PROFILE_SHA256
) -> Tier0Profile:
    """Return the profile in ``data`` after checking its digest and structure.

    Parameters
    ----------
    data : bytes
        The exact profile bytes.
    expected_sha256 : str
        The digest the bytes must have.

    Returns
    -------
    Tier0Profile
        The validated profile.

    Raises
    ------
    ProfileError
        When the digest differs, the document is not a JSON object, the row count
        or a row is malformed, a row id repeats, or the status vocabulary differs
        from :data:`STATUSES`.
    """
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        pinned = expected_sha256 == PINNED_PROFILE_SHA256
        named = f" of revision {PINNED_PROFILE_REVISION}" if pinned else ""
        raise ProfileError(
            f"profile digest {digest} differs from the pinned {expected_sha256}{named}"
        )
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ProfileError("profile is not UTF-8 JSON") from error
    if not isinstance(document, dict):
        raise ProfileError("profile is not a JSON object")
    revision = document.get("revision")
    if not isinstance(revision, str) or not revision:
        raise ProfileError("profile lacks a revision")
    if document.get("checker_statuses") != list(STATUSES):
        raise ProfileError("profile checker statuses differ from the auditor's vocabulary")
    raw_rows = document.get("practice_rows")
    if not isinstance(raw_rows, list):
        raise ProfileError("profile lacks a practice_rows list")
    count = document.get("practice_row_count")
    if type(count) is not int or count < 1:
        raise ProfileError("practice_row_count is not a positive integer")
    if count != len(raw_rows):
        raise ProfileError("practice_row_count differs from the number of practice rows")
    rows = tuple(_row(value, index) for index, value in enumerate(raw_rows))
    ids = [row.row_id for row in rows]
    if len(set(ids)) != len(ids):
        raise ProfileError("practice row ids repeat")
    return Tier0Profile(revision=revision, sha256=digest, rows=rows)


def load_tier0_profile(
    path: Path, *, expected_sha256: str = PINNED_PROFILE_SHA256
) -> Tier0Profile:
    """Read the profile at ``path`` and return it after :func:`parse_tier0_profile`."""
    try:
        data = path.read_bytes()
    except OSError as error:
        raise ProfileError(f"profile cannot be read: {path}") from error
    return parse_tier0_profile(data, expected_sha256=expected_sha256)
