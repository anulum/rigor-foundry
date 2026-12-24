# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — changes to a record that keep it JSON, for the fuzz targets
"""Change a JSON record without leaving JSON.

Random bytes are hardly ever a JSON object, so a fuzzer that changes bytes stays in front of
the record parsers. Here a change replaces, removes, adds or edits one value of a record, and
the parser behind it sees every variant.
"""

from __future__ import annotations

import copy
import json
import math
import random
from collections.abc import Callable, Mapping
from typing import Any, Final, TypeAlias

Container: TypeAlias = dict[Any, Any] | list[Any]
Place: TypeAlias = tuple[Container, Any]
"""A container of the document and the key or position of one value in it."""

VALUES: Final[tuple[object, ...]] = (
    *(None, True, False, 0, 1, -1, 2**63, 10**40, 0.5, 1e308, math.inf, math.nan),
    *("", " ", "\x00", "\ud800", "é", "..", "../x", "/", "0" * 40, "0" * 64, "a" * 600),
    *([], {}, [[]], [{}], {"": None}),
)
"""Values that a parser has to refuse in most places and to accept in few."""
CHARACTERS: Final = "aZ09 ./\\-_:\n\t\x00\x7fé\u2028\ud800\U0001f600"
BYTE_CHANGES: Final = 8
"""One change in so many is made to the bytes, for the layer that decodes JSON."""


def _places(document: Container) -> list[Place]:
    """Return the place of every value in the document."""
    places: list[Place] = []
    waiting = [document]
    while waiting:
        container = waiting.pop()
        for key in list(container) if isinstance(container, dict) else range(len(container)):
            places.append((container, key))
            if isinstance(container[key], dict | list):
                waiting.append(container[key])
    return places


def _other_value(choice: random.Random) -> object:
    """Return a copy of one of the values, because a later change may write into it."""
    return copy.deepcopy(choice.choice(VALUES))


def _edited(value: object, choice: random.Random) -> object:
    """Return a value close to the given one, or any other for a value without neighbours."""
    if isinstance(value, str) and value:
        start = choice.randrange(len(value))
        end = choice.randint(start, len(value))
        return value[:start] + choice.choice(("", *CHARACTERS, value[start:end] * 2)) + value[end:]
    if isinstance(value, int | float):
        return choice.choice((value + 1, value - 1, -value, float(value) / 2))
    return _other_value(choice)


def _change(document: Container, choice: random.Random) -> None:
    """Change one value of the document in place."""
    places = _places(document)
    container, key = choice.choice(places)
    kind = choice.randrange(6)
    if kind == 0:
        del container[key]
    elif kind == 1:
        other, name = choice.choice(places)
        container[key] = copy.deepcopy(other[name])
    elif kind == 2:
        container[key] = _other_value(choice)
    elif kind == 3 and isinstance(container, dict):
        container[choice.choice(CHARACTERS) * choice.randint(0, 3)] = _other_value(choice)
    elif isinstance(container, list) and kind == 3:
        container.insert(choice.randint(0, len(container)), copy.deepcopy(container[key]))
    else:
        container[key] = _edited(container[key], choice)


def _document(data: bytes, record: Mapping[str, object], choice: random.Random) -> Container:
    """Return the input as a document with one field of the record set back, or the record."""
    try:
        document = json.loads(data)
    except (ValueError, RecursionError):
        document = None
    if not isinstance(document, dict) or not document:
        return copy.deepcopy(dict(record))
    name = choice.choice(sorted(record))
    document[name] = copy.deepcopy(record[name])
    return document


def mutate_record(
    data: bytes,
    max_size: int,
    seed: int,
    record: Mapping[str, object],
    mutate_bytes: Callable[[bytes, int], bytes],
) -> bytes:
    """Return a changed input for the fuzzer, JSON in all but one case of eight.

    Parameters
    ----------
    data : bytes
        The input to change.
    max_size : int
        The most bytes the result may have.
    seed : int
        What decides the change; the same arguments give the same result.
    record : Mapping[str, object]
        A record that the parser accepts. It stands in for an input that is no JSON object.
    mutate_bytes : Callable[[bytes, int], bytes]
        The byte mutation of the fuzzer.

    Returns
    -------
    bytes
        The changed input.
    """
    choice = random.Random(seed)
    if choice.randrange(BYTE_CHANGES) == 0:
        return mutate_bytes(data, max_size)
    try:
        document = _document(data, record, choice)
        for _ in range(choice.randint(1, 3)):
            _change(document, choice)
            if not document:
                break
        changed = json.dumps(document).encode()
    except RecursionError:
        return mutate_bytes(data, max_size)
    return changed if len(changed) <= max_size else mutate_bytes(data, max_size)
