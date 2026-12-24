# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tier0-audit rows that an owner decision takes out
"""Read which profile rows an owner decision takes out for a repository.

The repository standard asks for a written reason with every row that does not apply. A
text in the repository alone cannot give it, or every repository could excuse itself.
Three things have to agree: the caller names the decision record, the record is an
approved decision of the owner that names the repository and the rows in one line of a
fixed form, and the repository's ``GOVERNANCE.md`` cites the record by its SHA-256.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

DECISION_LINE: Final = "Tier 0 rows that do not apply to"
"""How the line of a decision record begins that takes rows out."""

_LINE: Final = re.compile(
    rf"{DECISION_LINE} (?P<repository>[A-Za-z0-9-]+/[A-Za-z0-9_.-]+): "
    r"(?P<rows>[FCPR][0-9]{2}(?:, [FCPR][0-9]{2})*)"
)
_AUTHORITY: Final = {
    "record_type": re.compile(r"decision"),
    "status": re.compile(r"approved"),
    "decided_by": re.compile(r"owner(?: \(.*)?"),
}
"""What the header of a record says when the owner has decided."""
_CITATION: Final = re.compile(r"Decision record[^\n:]{0,80}:\s*sha256:([0-9a-f]{64})")


class RowExceptionError(ValueError):
    """Raised when a record may not take rows out or names them in another form."""


@dataclass(frozen=True)
class RowException:
    """The rows that one decision record takes out for one repository.

    Attributes
    ----------
    decision_sha256 : str
        The digest of the record.
    repository : str
        The repository as the record names it, ``owner/name``.
    rows : tuple[str, ...]
        The profile rows, as the record lists them.
    """

    decision_sha256: str
    repository: str
    rows: tuple[str, ...]


def _decided_by_the_owner(text: str) -> bool:
    """Return whether a record's header names an approved decision of the owner."""
    opening, *rest = text.splitlines() or [""]
    if opening != "---" or "---" not in rest:
        return False
    header = [line.partition(":") for line in rest[: rest.index("---")]]
    for field, form in _AUTHORITY.items():
        values = [value.strip(" '\"") for name, _separator, value in header if name == field]
        if len(values) != 1 or form.fullmatch(values[0]) is None:
            return False
    return True


def _names_the_repository(named: str, audited: str) -> bool:
    """Return whether a record's ``owner/name`` is the audited repository.

    The owner counts only when the audit's name has one.
    """
    if "/" not in audited:
        named = named.partition("/")[2]
    return named.casefold() == audited.casefold()


def decision_row_exceptions(records: Iterable[tuple[str, bytes]]) -> tuple[RowException, ...]:
    """Return the rows that owner decision records take out.

    A line counts when it starts with :data:`DECISION_LINE`, after an optional list
    mark. A record without such a line takes no row out. A record with one has to be an
    approved decision of the owner by its own header; whether the header tells the truth
    is for the caller who names the record.

    Parameters
    ----------
    records : Iterable[tuple[str, bytes]]
        Each record's name and exact bytes.

    Returns
    -------
    tuple[RowException, ...]
        One entry for each such line, in the order of the records.

    Raises
    ------
    RowExceptionError
        When a record with such a line is no approved decision of the owner, or the line
        has another form than ``Tier 0 rows that do not apply to owner/name: F12, F15``.
    """
    exceptions = []
    for name, data in records:
        digest = hashlib.sha256(data).hexdigest()
        record = data.decode("utf-8", errors="replace")
        approved = _decided_by_the_owner(record)
        for line in record.splitlines():
            text = line.strip().removeprefix("- ")
            if not text.startswith(DECISION_LINE):
                continue
            if not approved:
                raise RowExceptionError(
                    f"decision record {name!r}: only an approved decision of the owner takes "
                    "rows out; its header must hold 'record_type: decision', "
                    "'status: approved' and 'decided_by: owner', each once"
                )
            match = _LINE.fullmatch(text)
            if match is None:
                raise RowExceptionError(
                    f"decision record {name!r}: a line that takes rows out must read "
                    f"'{DECISION_LINE} owner/name: F12, F15'"
                )
            exceptions.append(
                RowException(digest, match["repository"], tuple(match["rows"].split(", ")))
            )
    return tuple(exceptions)


def cited_row_exceptions(
    exceptions: Sequence[RowException], repository: str, governance: str
) -> dict[str, str]:
    """Return the rows that decisions take out for a repository that cites them.

    Parameters
    ----------
    exceptions : Sequence[RowException]
        What the named decision records take out.
    repository : str
        The repository's name in the audit, with or without its owner. Letter case does
        not count.
    governance : str
        The committed text of the repository's ``GOVERNANCE.md``.

    Returns
    -------
    dict[str, str]
        Row id to the digest of the decision record.
    """
    cited = set(_CITATION.findall(governance))
    return {
        row_id: exception.decision_sha256
        for exception in exceptions
        if exception.decision_sha256 in cited
        and _names_the_repository(exception.repository, repository)
        for row_id in exception.rows
    }
