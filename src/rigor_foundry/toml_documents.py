# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — TOML documents of a repository
"""Parse the TOML of a repository, which decides how deep its values are nested."""

from __future__ import annotations

import tomllib
from typing import Any, Final

_DEEPEST: Final = 128
"""More levels than any real document has, and few enough for every reader of its values."""


def parse_toml(text: str) -> dict[str, Any]:
    """Parse one TOML document.

    Parameters
    ----------
    text : str
        The document.

    Returns
    -------
    dict[str, Any]
        Its tables and values.

    Raises
    ------
    ValueError
        If the text is not TOML, or if its tables and arrays are nested deeper than 128 levels.
        Each part of a dotted key is a table, and Python's parser reads any number of them.
    """
    try:
        document = tomllib.loads(text)
    except RecursionError:
        raise ValueError("the TOML document is nested too deeply") from None
    level: list[Any] = [document]
    for _ in range(_DEEPEST):
        level = [
            inner
            for outer in level
            for inner in (outer.values() if isinstance(outer, dict) else outer)
            if isinstance(inner, dict | list)
        ]
        if not level:
            return document
    raise ValueError("the TOML document is nested too deeply")
