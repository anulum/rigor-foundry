# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — one tracked file and what its readers share
"""Hold one tracked file with its lines and, if it is Python, its syntax, each read once."""

from __future__ import annotations

import ast
import hashlib
from functools import cached_property

from .git_inventory import TrackedFile
from .line_numbers import text_lines
from .python_syntax import SyntaxNodes, parse_python


class SourceFile:
    """One tracked file, whose lines and syntax are read at most once, when somebody asks.

    Parameters
    ----------
    item : TrackedFile
        The tracked file.
    suffix : str, default=".py"
        The end of the names that are Python for the reader. Stub files have ``.pyi``.
    """

    def __init__(self, item: TrackedFile, suffix: str = ".py") -> None:
        self.item = item
        self._suffix = suffix

    @cached_property
    def lines(self) -> list[str]:
        """The lines of the file without their ends, none for a file without text."""
        return text_lines(self.item.text or "")

    def line_sha256(self, line: int) -> str:
        """Return the SHA-256 of one line without its end.

        Parameters
        ----------
        line : int
            The number of the line, from 1. A number outside the file names an empty line.

        Returns
        -------
        str
            The digest of the line in UTF-8, as 64 hexadecimal digits.
        """
        content = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def line_evidence(self, line: int) -> str:
        """Return the identities of the file and of one line, without the text of the line.

        Parameters
        ----------
        line : int
            The number of the line, from 1. A number outside the file names an empty line.

        Returns
        -------
        str
            ``file_sha256=...; line_sha256=...``
        """
        return f"file_sha256={self.item.content_digest}; line_sha256={self.line_sha256(line)}"

    @cached_property
    def _parsed(self) -> ast.Module | SyntaxError | None:
        """The parsed file, the reason why it does not parse, or ``None`` for no Python."""
        if self.item.text is None or not self.item.path.endswith(self._suffix):
            return None
        try:
            return parse_python(self.item.text, self.item.path)
        except SyntaxError as error:
            return error

    @property
    def tree(self) -> ast.Module | None:
        """The parsed file, or ``None`` when it is no Python or does not parse.

        The parser runs under the warning filters that are in force at the first question,
        and its warnings appear once.
        """
        return self._parsed if isinstance(self._parsed, ast.Module) else None

    @property
    def syntax_error(self) -> SyntaxError | None:
        """The reason why the parser refuses the file, or ``None``."""
        return self._parsed if isinstance(self._parsed, SyntaxError) else None

    @property
    def syntax_error_line(self) -> int:
        """The line of the file that the parser names for its refusal.

        It names none for a file that is too deeply nested, which gives the first line, and the
        one behind the end for a block without a body, which gives the last.
        """
        named = getattr(self.syntax_error, "lineno", None) or 1
        return max(1, min(named, len(self.lines)))

    @cached_property
    def syntax(self) -> SyntaxNodes | None:
        """The nodes of the file by kind, or ``None`` for a file without a tree."""
        return None if self.tree is None else SyntaxNodes(self.tree)
