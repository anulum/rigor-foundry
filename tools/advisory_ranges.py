# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the versions that a maintainer's advisory names
"""Say whether an advisory of a repository names a version.

Maintainers write the affected versions as free text: ``>= 16.0.0, <= 16.5.1``, ``7.0.0 -
7.29.14``, ``0.15.0 and earlier``. Every part of such a text has to be understood. One that is
not makes the answer unknown, unless another part names the version already.

A range without an upper end is closed by the repaired versions. Those of the version's own minor
line decide, without one those of its own major version, otherwise all of them; none may lie above
the version.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Final

from packaging.version import Version

_PART: Final = re.compile(
    r"\s*(?:(>=|<=|<|>|=)\s*v?(\d[\w.+?-]*)|v?(\d[\w.+?-]*)|(,)|(?<=\s)(-)(?=\s))"
)
_SPELLINGS: Final = (
    (r"^\s*v?(\d[\w.+-]*) (?:and|or) (?:earlier|below|older|prior)\s*$", r"<= \1"),
    ("≤|=<", "<="),
    ("≥|=>", ">="),
    ("==", "="),
    (r"&&?|\band\b", " "),
    (r"\b(?:through|to)\b", " - "),
)
_RISING: Final = (">", ">=")
_FALLING: Final = ("<", "<=")

_End = tuple[str, str]
"""One end of a line of versions: its sign and its version."""
_OPEN: Final[_End] = ("", "")
"""The end that a line does not have."""
_Line = tuple[_End, _End]
"""A line of versions, lower end first. A single version is both ends with the sign ``=``."""
_Part = tuple[str, str, bool]
"""Sign, version, and whether no comma stands before the part. A bare version has the sign
``""`` and a dash between two versions the sign ``-``."""


def _number(text: str) -> Version:
    """Read a version; a canary build counts as a pre-release and ``16.3.?`` as ``16.3.0``."""
    plain = re.sub(r"\.\?.*$", ".0", text.strip().lstrip("v"))
    return Version(re.sub(r"-canary\.(\d+)", r"a\1", plain))


def _parts(group: str) -> list[_Part]:
    """Take one group of a range apart, or refuse it."""
    found: list[_Part] = []
    place, joined = 0, False
    for part in _PART.finditer(group):
        if part.start() != place:
            break
        place = part.end()
        sign, bound, bare, comma, _ = part.groups()
        if not comma:
            found.append((sign or ("" if bare else "-"), bound or bare or "", joined))
        joined = not comma
    if place != len(group.rstrip()) or not found:
        raise ValueError(group)
    return found


def _dashed(first: _Part, last: _Part, group: str) -> _Line:
    """Return the line between two bare versions."""
    if first[0] or last[0] or not last[1]:
        raise ValueError(group)
    return (">=", first[1]), ("<=", last[1])


def _first_line(parts: list[_Part], group: str) -> tuple[_Line, int]:
    """Return the first line of versions of a group, and how many parts it takes."""
    nothing = ("", "", False)
    first, second, third = [*parts, nothing, nothing][:3]
    (sign, bound, _), (after, end, joined) = first, second
    if sign == "-" or re.fullmatch(r"\d[\d.]*-\d[\d.]*", bound):
        raise ValueError(group)
    if after == "-":
        return _dashed(first, third, group), 3
    closed = after in _FALLING
    if sign in ("", "="):
        if closed and joined:
            return ((">=", bound), (after, end)), 2
        return (("=", bound), ("=", bound)), 1
    if sign in _RISING:
        return (((sign, bound), (after, end)), 2) if closed else (((sign, bound), _OPEN), 1)
    backwards = after in _RISING and third[0] not in _FALLING
    if backwards and _number(end) < _number(bound):
        return ((after, end), (sign, bound)), 2
    return (_OPEN, (sign, bound)), 1


def _lines(group: str) -> Iterator[_Line]:
    """Yield every line of versions that a group names."""
    parts = _parts(group)
    while parts:
        (low, top), width = _first_line(parts, group)
        if low[0] in _RISING and top[0] and _number(low[1]) > _number(top[1]):
            raise ValueError(group)
        yield low, top
        parts = parts[width:]


def _holds(mine: Version, end: _End) -> bool:
    """Say whether a version lies on the right side of one end of a line."""
    sign, bound = end[0], _number(end[1])
    inside = mine > bound if sign in _RISING else mine < bound
    return inside or (sign.endswith("=") and mine == bound)


def _unrepaired(mine: Version, patched: str) -> bool:
    """Say whether the repaired versions leave a line open that has no upper end."""
    fixes = [_number(fix) for fix in re.findall(r"v?\d[\w.+?-]*", patched)]
    minor = [fix for fix in fixes if fix.release[:2] == mine.release[:2]]
    deciding = minor or [fix for fix in fixes if fix.major == mine.major] or fixes
    return not deciding or any(fix > mine for fix in deciding)


def _single(version: str, mine: Version, named: str, group: str) -> bool:
    """Say whether one named version is ours; ``11.0.x`` names a series."""
    plain = version.lstrip("v")
    if named.lower().endswith(".x"):
        return plain.startswith(named[:-1])
    if named.count(".") < 2 and plain.startswith(f"{named}."):
        # "8, 9, 10" can mean three versions or three whole series.
        raise ValueError(group)
    return mine == _number(named)


def _touches(version: str, group: str, patched: str) -> bool:
    """Say whether one group of a range names a version, or refuse the group."""
    mine, tops, hit = _number(version), list[_End](), False
    for low, top in _lines(group):
        if low[0] == "=":
            hit |= _single(version, mine, low[1], group)
        elif low == _OPEN:
            tops.append(top)
        elif top == _OPEN:
            hit |= _holds(mine, low) and _unrepaired(mine, patched)
        else:
            hit |= _holds(mine, low) and _holds(mine, top)
    # "<3.1.1, <2.1.3" ends two major versions. Each end speaks for its own one where it has one.
    near = [top for top in tops if _number(top[1]).major == mine.major]
    return hit or any(_holds(mine, top) for top in near or tops)


def affects(version: str, affected: str, patched: str) -> bool | None:
    """Say whether an advisory names a version.

    Parameters
    ----------
    version : str
        The version in question.
    affected : str
        The affected versions, as the maintainer wrote them.
    patched : str
        The repaired versions, as the maintainer wrote them. They close a range without an
        upper end.

    Returns
    -------
    bool | None
        The answer, or None when a person has to read the text.
    """
    text = affected
    for wrong, right in _SPELLINGS:
        text = re.sub(wrong, right, text, flags=re.IGNORECASE)
    unread = False
    for group in re.split(r"\|\||;", text.strip().strip(";")):
        try:
            if _touches(version, group, patched):
                return True
        except ValueError:
            unread = True
    return None if unread else False
