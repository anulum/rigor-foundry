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
from typing import Any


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
        If the text is not TOML, or if its values or the parts of a key are nested more deeply
        than the parser of Python follows them.
    """
    try:
        return tomllib.loads(text)
    except RecursionError:
        raise ValueError("the TOML document is nested too deeply") from None
