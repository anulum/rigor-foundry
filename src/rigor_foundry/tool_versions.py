# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Versions of gate tools
"""Say which texts name one release of a tool."""

from __future__ import annotations

import re

from .audit_primitives import require_string
from .model_primitives import require_semantic_version

_PYTHON_VERSION = re.compile(
    r"(?:[1-9][0-9]*!)?(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*"
    r"(?:(?:a|b|rc)(?:0|[1-9][0-9]*))?(?:\.post(?:0|[1-9][0-9]*))?(?:\.dev(?:0|[1-9][0-9]*))?"
    r"(?:\+(?:0|[1-9][0-9]*|[0-9]*[a-z][0-9a-z]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-z][0-9a-z]*))*)?"
)


def require_tool_version(value: object, field: str) -> str:
    """Return the version of a tool, a semantic version or one of a Python distribution.

    Parameters
    ----------
    value : object
        The version to check.
    field : str
        Name of the member, for the message.

    Returns
    -------
    str
        The version, unchanged.

    Raises
    ------
    ValueError
        If the version is neither a semantic version nor a Python version in its normal
        form. Another spelling, such as ``1.0.DEV1``, is refused, so one version has one
        digest.

    Notes
    -----
    A value that is no text is refused by :func:`require_string` with a ``ValueError``.
    """
    text = require_string(value, field)
    if _PYTHON_VERSION.fullmatch(text) is not None:
        return text
    try:
        return require_semantic_version(text, field)
    except ValueError:
        raise ValueError(
            f"{field} must be a semantic version or a Python version in its normal form"
        ) from None
