# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — who made a commit and its signatures
"""Read the makers and the signatures of one commit from what Git keeps of it."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

AUTHORSHIP_TRAILERS = ("Seat", "Co-authored-by", "Signed-off-by")
"""Trailer keys whose values name who made a commit; a key is matched case-insensitively."""

_AUTHORSHIP_LINE = re.compile(
    r"(?:" + "|".join(re.escape(key) for key in AUTHORSHIP_TRAILERS) + r")\s*:\s*(?P<value>.+)",
    re.IGNORECASE,
)
_NAMED_ADDRESS = re.compile(r"(?P<name>(?:.*\S)?)\s*<(?P<address>[^<>]*)>\s*")
_AUTHORED_BY = re.compile(r"Authored by (?P<names>.+?) \((?P<address>[^()\s]+)\)\s*")
_NAME_SEPARATOR = re.compile(r"(?:(?<!\s)\s+)?(?:&|,|\band\b)\s*")
_SIGNATURE_HEADERS = (b"gpgsig ", b"gpgsig-sha256 ")


@dataclass(frozen=True)
class CommitRecord:
    """When Git recorded one commit, every identity that made it, and its signatures.

    ``signatures`` holds every armoured signature the commit object carries, under
    ``gpgsig`` and ``gpgsig-sha256``, exactly as written; an unsigned commit has
    none. They are not verified here.
    """

    committed_at: datetime
    identities: frozenset[str]
    signatures: tuple[str, ...]


def _named_identities(value: str) -> tuple[str, ...]:
    """Return the name and the address of a ``Name <address>`` value, or the value itself."""
    matched = _NAMED_ADDRESS.fullmatch(value)
    if matched is None:
        return (value,)
    return matched["name"], matched["address"]


def message_identities(message: str) -> list[str]:
    """Return the identities a commit message names as its makers.

    Every line, wherever it stands, is read: an :data:`AUTHORSHIP_TRAILERS` line
    gives its value (a ``Name <address>`` value gives both), and an
    ``Authored by <names> (<address>)`` line gives each name and the address. A
    line Git would not parse as a trailer still counts, so a commit cannot hide
    a maker by breaking its trailer block.
    """
    identities: list[str] = []
    for line in message.splitlines():
        stripped = line.strip()
        trailer = _AUTHORSHIP_LINE.fullmatch(stripped)
        if trailer is not None:
            identities.extend(_named_identities(trailer["value"].strip()))
            continue
        authored = _AUTHORED_BY.fullmatch(stripped)
        if authored is not None:
            identities.extend(_NAME_SEPARATOR.split(authored["names"]))
            identities.append(authored["address"])
    return identities


def commit_signatures(commit_object: bytes) -> tuple[str, ...]:
    """Return every armoured signature in a raw commit object's headers."""
    headers = commit_object.split(b"\n\n", 1)[0].split(b"\n")
    found: list[str] = []
    for index, line in enumerate(headers):
        header = next((name for name in _SIGNATURE_HEADERS if line.startswith(name)), None)
        if header is None:
            continue
        lines = [line.removeprefix(header)]
        for continuation in headers[index + 1 :]:
            if not continuation.startswith(b" "):
                break
            lines.append(continuation[1:])
        found.append(b"\n".join(lines).decode("utf-8", errors="replace"))
    return tuple(found)
