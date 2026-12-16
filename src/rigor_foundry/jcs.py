# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — RFC 8785 JSON canonicalisation
"""Serialise JSON values as RFC 8785 JCS bytes over the whole I-JSON value domain.

The serialisation follows RFC 8785: members sorted by their UTF-16 code units,
no insignificant whitespace, minimal string escaping, and numbers formatted as
ECMAScript ``Number.prototype.toString`` formats an IEEE 754 double. Values that
I-JSON (RFC 7493) excludes are refused rather than approximated: integers beyond
the safe range of a double, non-finite numbers, unpaired surrogates, member names
that are not strings, and values that are not JSON.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from typing import Final

MAX_SAFE_INTEGER: Final = 2**53 - 1
MAX_NESTING: Final = 128
_ESCAPES: Final = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
}


class CanonicalJsonError(ValueError):
    """A value or a document outside RFC 8785 and I-JSON."""


def _string(text: str) -> str:
    """Return one JSON string with the minimal escaping RFC 8785 requires."""
    parts = ['"']
    for character in text:
        code = ord(character)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalJsonError("JSON text must not contain an unpaired surrogate")
        escaped = _ESCAPES.get(character)
        if escaped is not None:
            parts.append(escaped)
        elif code < 0x20:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(character)
    parts.append('"')
    return "".join(parts)


def _integer(value: int) -> str:
    """Return one integer that a double represents exactly."""
    if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
        raise CanonicalJsonError("JSON integers must lie within the I-JSON safe range")
    return str(value)


def _number(value: float) -> str:
    """Format one finite double as ECMAScript ``Number.prototype.toString`` does.

    ``repr`` gives the shortest digit string that reads back as the same double,
    which is the digit string ECMAScript chooses. Only the placement of the
    decimal point and the exponent differ, and they follow RFC 8785 section
    3.2.2.3.
    """
    if not math.isfinite(value):
        raise CanonicalJsonError("JSON numbers must be finite")
    if value == 0:
        return "0"
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    significant = (whole + fraction).lstrip("0")
    point = len(whole) + int(exponent or "0") - (len(whole + fraction) - len(significant))
    digits = significant.rstrip("0")
    count = len(digits)
    if count <= point <= 21:
        text = digits + "0" * (point - count)
    elif 0 < point <= 21:
        text = f"{digits[:point]}.{digits[point:]}"
    elif -6 < point <= 0:
        text = "0." + "0" * -point + digits
    else:
        shift = point - 1
        fraction_text = f".{digits[1:]}" if count > 1 else ""
        text = f"{digits[0]}{fraction_text}e{'+' if shift > 0 else '-'}{abs(shift)}"
    return f"-{text}" if value < 0 else text


def _utf16_order(name: str) -> bytes:
    """Order member names by their UTF-16 code units, as RFC 8785 requires."""
    return name.encode("utf-16-be", "surrogatepass")


def _serialise(value: object, depth: int) -> str:
    """Return the canonical text of one JSON value."""
    if depth > MAX_NESTING:
        raise CanonicalJsonError(f"JSON values must not nest deeper than {MAX_NESTING} levels")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return _integer(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, Mapping):
        names: list[str] = []
        for name in value:
            if not isinstance(name, str):
                raise CanonicalJsonError("JSON member names must be strings")
            names.append(name)
        members = (
            f"{_string(name)}:{_serialise(value[name], depth + 1)}"
            for name in sorted(names, key=_utf16_order)
        )
        return "{" + ",".join(members) + "}"
    if isinstance(value, list | tuple):
        return "[" + ",".join(_serialise(item, depth + 1) for item in value) + "]"
    raise CanonicalJsonError(f"{type(value).__name__} is not a JSON value")


def canonical_json_bytes(value: object) -> bytes:
    """Return the RFC 8785 canonical UTF-8 bytes of one JSON value.

    Parameters
    ----------
    value : object
        ``None``, a bool, an int, a float, a str, a mapping with string keys, or a
        list or tuple of such values.

    Returns
    -------
    bytes
        The canonical serialisation, with no trailing newline.

    Raises
    ------
    CanonicalJsonError
        If the value lies outside RFC 8785 and I-JSON.
    """
    return _serialise(value, 0).encode("utf-8")


def jcs_sha256(value: object) -> str:
    """Return the lowercase SHA-256 hex digest of the canonical bytes of ``value``."""
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def load_json_document(data: bytes, *, label: str) -> object:
    """Parse strict UTF-8 JSON, refusing repeated member names and non-JSON constants.

    Parameters
    ----------
    data : bytes
        The complete document.
    label : str
        The document's name in refusal messages.

    Returns
    -------
    object
        The parsed value. Canonicalising it applies the I-JSON value checks.

    Raises
    ------
    CanonicalJsonError
        If the bytes are not UTF-8, not JSON, repeat a member name or use ``NaN``,
        ``Infinity`` or ``-Infinity``.
    """

    def members(pairs: list[tuple[str, object]]) -> dict[str, object]:
        """Build one object, refusing a repeated member name."""
        result: dict[str, object] = {}
        for name, item in pairs:
            if name in result:
                raise CanonicalJsonError(f"{label} repeats the member name {name!r}")
            result[name] = item
        return result

    def constant(name: str) -> object:
        """Refuse the non-JSON constants Python's parser accepts."""
        raise CanonicalJsonError(f"{label} contains the non-JSON constant {name}")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonicalJsonError(f"{label} is not UTF-8") from exc
    try:
        return json.loads(text, object_pairs_hook=members, parse_constant=constant)
    except json.JSONDecodeError as exc:
        raise CanonicalJsonError(f"{label} is not JSON: {exc.msg}") from exc
    except RecursionError as exc:
        raise CanonicalJsonError(f"{label} nests too deeply") from exc
