# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what a script that Node runs starts itself
"""Return the commands and the packages of a script that Node runs.

A script such as ``scripts/check.mjs`` starts other programs with a text for a shell, or with
a program and the list of its arguments, and it can use a tool as a package: ``import
{ Application } from "typedoc"`` runs TypeDoc without a command. The code is searched and not
parsed, so a command that is put together from variables is seen only in part.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Final

from .tier0_started_programs import as_line

_REMARK: Final = re.compile(r"(?m)^[ \t]*(?://|/?\*).*$")
_PACKAGE: Final = re.compile(
    r"(?:\bfrom\s+|\bimport\s+|\b(?:import|require)\(\s*)[\"'](?!node:)((?:@[\w.-]+/)?[\w-][\w.-]*)"
)
_FOR_A_SHELL: Final = re.compile(r"\bexec(?:Sync)?\(\s*([\"'`])([^\n]*?)\1")
_WORD: Final = r"(?:\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`|[\w$.]++)"
_WITH_A_LIST: Final = re.compile(rf"({_WORD})\s*,\s*\[((?:\s*+{_WORD}\s*+,?)*+)\s*\]")


def node_commands(code: str) -> Iterator[str]:
    """Yield what a script of Node starts.

    Parameters
    ----------
    code : str
        The text of the script.

    Yields
    ------
    str
        A command as one line, or the name of a package that the script uses. A variable
        stands in a command with its name, and the program of Node itself as ``node``.
    """
    text = _REMARK.sub("", code)
    for found in _PACKAGE.finditer(text):
        yield found[1]
    for found in _FOR_A_SHELL.finditer(text):
        yield found[2]
    for program, arguments in _WITH_A_LIST.findall(text):
        yield as_line([*map(_told, [program, *re.findall(_WORD, arguments)])])


def _told(word: str) -> str:
    """Return a word of a command: a text without its quotes, or the name of a variable."""
    if word[0] in "\"'`":
        return word[1:-1]
    name = word.rpartition(".")[2]
    return "node" if name == "execPath" else name
