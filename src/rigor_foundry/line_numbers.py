# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the number of every line of a text
"""Number the lines of a file as an editor, a compiler and Git do.

``str.splitlines`` also ends a line at a form feed, a vertical tab and six other characters, and
a YAML parser at three of them. No reader of a source file does, so every line behind such a
character would get a wrong number.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Final

_LINE_END: Final = re.compile(r"\r\n|\r|\n")


def text_lines(text: str) -> list[str]:
    r"""Split a text into its lines, without their ends.

    Parameters
    ----------
    text : str
        The text of a file.

    Returns
    -------
    list[str]
        The lines between ``\n``, ``\r\n`` and ``\r``. A last line without an end counts.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return lines if lines[-1] else lines[:-1]


class LineNumbers:
    """The line of every place in one text, and the text of every span of lines.

    Parameters
    ----------
    text : str
        The text of a file.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts = [0]
        self._starts += (
            end for match in _LINE_END.finditer(text) if (end := match.end()) < len(text)
        )

    def at(self, position: int) -> int:
        """Return the line of one character.

        Parameters
        ----------
        position : int
            The place in the text, from 0. A place before or behind the text counts as its
            first or last line.

        Returns
        -------
        int
            The number of the line, from 1. The end of a line belongs to the line.
        """
        return max(1, bisect_right(self._starts, position))

    def span(self, first: int, last: int) -> str:
        """Return the lines from one number to another with their ends.

        Parameters
        ----------
        first : int
            The number of the first line, from 1.
        last : int
            The number of the last line. Lines behind the end of the text are left out.

        Returns
        -------
        str
            The exact text of these lines.
        """
        starts = [*self._starts, len(self._text)]
        return self._text[starts[first - 1] : starts[min(last, len(self._starts))]]
