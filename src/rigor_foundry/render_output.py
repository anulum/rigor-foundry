# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — presentation encoders
"""Encode displayed text and JSON documents without changing evidence values."""

from __future__ import annotations

import json
import re

_BACKTICK_RUN = re.compile(r"`+")


def display_text(value: str, *, delimiters: str = "") -> str:
    """Percent-encode non-printable characters, percent signs and reserved delimiters.

    Parameters
    ----------
    value : str
        Exact string to display.
    delimiters : str
        Additional characters reserved by the surrounding display grammar.

    Returns
    -------
    str
        Printable text with UTF-8 bytes encoded as uppercase percent escapes.
    """
    reserved = "%" + delimiters
    return "".join(
        character
        if character.isprintable() and character not in reserved
        else "".join(f"%{byte:02X}" for byte in character.encode("utf-8", "surrogatepass"))
        for character in value
    )


def markdown_code_span(value: str) -> str:
    """Display a value in a CommonMark code span with an unambiguous fence.

    Parameters
    ----------
    value : str
        Exact text before display encoding.

    Returns
    -------
    str
        One code span whose contents cannot close the chosen fence.
    """
    displayed = display_text(value)
    longest = max((len(match.group()) for match in _BACKTICK_RUN.finditer(displayed)), default=0)
    fence = "`" * (longest + 1)
    if (
        displayed.startswith("`")
        or displayed.endswith("`")
        or (displayed.startswith(" ") and displayed.endswith(" ") and displayed.strip(" "))
    ):
        displayed = f" {displayed} "
    return f"{fence}{displayed}{fence}"


def escape_json_document(text: str) -> str:
    """Escape non-printable characters in an already serialised JSON document.

    Parameters
    ----------
    text : str
        A valid JSON document, with string controls already escaped by its writer.

    Returns
    -------
    str
        The same JSON values. Layout whitespace and printable Unicode stay intact.
    """
    if text.isascii() and "\x7f" not in text:
        return text
    return "".join(
        character
        if character.isprintable() or character in "\t\n\r"
        else json.dumps(character, ensure_ascii=True)[1:-1]
        for character in text
    )


def json_document(
    value: object,
    *,
    indent: int | None = None,
    sort_keys: bool = False,
    allow_nan: bool = True,
    separators: tuple[str, str] | None = None,
) -> str:
    """Serialise a document for display or export with lossless Unicode escapes.

    Parameters
    ----------
    value : object
        JSON-compatible data.
    indent : int or None
        Indentation passed to the standard JSON encoder.
    sort_keys : bool
        Whether to write object keys in sorted order.
    allow_nan : bool
        Whether to retain the caller's support for non-finite numbers.
    separators : tuple of str or None
        Item and member separators passed to the standard encoder.

    Returns
    -------
    str
        JSON with exact decoded values and no raw non-printable string contents.
    """
    return escape_json_document(
        json.dumps(
            value,
            ensure_ascii=False,
            indent=indent,
            sort_keys=sort_keys,
            allow_nan=allow_nan,
            separators=separators,
        )
    )
