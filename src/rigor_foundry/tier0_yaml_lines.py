# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — line readers of YAML for tier0-audit
"""Read single lines and block scalars of a YAML file with the standard library only.

The readers of workflows and of commit hooks both take these files line by line, so a
rule sees the text as it was written. Comments, quotes, one ``key: value`` line and the
lines of a block scalar are read here for both. The code is ported from the ecosystem's
reviewed reference checker (sha256 ``78c962c9…``), except that a folded ``>`` block is
joined as YAML joins it. The module stays AGPL-3.0-or-later as one of RIGOR-FOUNDRY's
hybrid modules, by the rights holder's decision recorded in ``REUSE.toml``.
"""

from __future__ import annotations

import re

_KEY_VALUE_RE = re.compile(r'^(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_.-]+))\s*:(?:\s+(.*)|\s*)$')

BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")
"""The header of a block scalar, the whole value behind its key."""


def strip_comment(line: str) -> str:
    """Return a line without a trailing comment outside quotes.

    Parameters
    ----------
    line : str
        One line, with its indentation.

    Returns
    -------
    str
        The text before a ``#`` that starts the line or follows white space, without white
        space at its end. A ``#`` between quotes is text.
    """
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace())
        ):
            return line[:idx].rstrip()
    return line.rstrip()


def unquote(val: str) -> str:
    """Return a scalar without its surrounding quotes.

    Parameters
    ----------
    val : str
        The value behind a key or a dash.

    Returns
    -------
    str
        The value without white space around it and without one pair of equal quotes.
    """
    cleaned = val.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        return cleaned[1:-1].strip()
    return cleaned


def split_key_value(content: str) -> tuple[str, str] | None:
    """Split one ``key: value`` line.

    Parameters
    ----------
    content : str
        One line without indentation and comment.

    Returns
    -------
    tuple[str, str] | None
        The key without quotes and the value as written, empty where the line has none;
        ``None`` for a line of another form.
    """
    match = _KEY_VALUE_RE.match(content)
    if not match:
        return None
    key = match.group(1) or match.group(2) or match.group(3) or ""
    rest = (match.group(4) or "").strip()
    return key, rest


def read_block_scalar(
    lines: list[str], start: int, parent_indent: int, header: str = "|"
) -> tuple[str, int]:
    """Return a block scalar's text and the index of the line after it.

    Parameters
    ----------
    lines : list[str]
        Every line of the file.
    start : int
        The line after the block's header.
    parent_indent : int
        Indentation of the key; the block ends at the next text that is not deeper.
    header : str, default="|"
        ``|`` keeps every line. ``>`` folds as YAML does: between two lines at the block's
        own indentation stands a space, or one new line for each empty line there.

    Returns
    -------
    tuple[str, int]
        The text without indentation and closing empty lines, and the index of the first line
        behind the block.
    """
    parts: list[str] = []
    base = -1
    blanks = 0
    foldable = False
    idx = start
    while idx < len(lines):
        raw = lines[idx]
        text = raw.lstrip(" ") if raw.strip() else ""
        indent = len(raw) - len(text)
        if text and indent <= parent_indent:
            break
        idx += 1
        if not text:
            blanks += 1
            continue
        base = indent if base < 0 else base
        before, foldable = foldable, header.startswith(">") and indent == base
        parts.append(("\n" * blanks or " ") if before and foldable else "\n" * (blanks + 1))
        parts.append(text)
        blanks = 0
    return "".join(parts)[1:], idx
