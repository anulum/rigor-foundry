# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — which programs a text of commands or a Python script starts
"""Read which programs commands start, without running them.

``mypy tools/gate.py`` reads that script and ``python tools/gate.py`` runs it, so the row
that asks what a hosted job does has to tell the two apart. The program of a command is its
first word behind assignments and launchers, such as ``sudo``, ``timeout 60`` or ``uv run``.
For an interpreter it is the script, the module behind ``-m`` or the text behind ``-c``. A
Python script starts what its calls and its tables of commands hold.

A program that a loop or a function of the shell gets as a variable is not seen, and a
command behind a condition counts like any other.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Iterable, Iterator
from typing import Final

from .tier0_make_recipes import enforced

_EXPRESSION: Final = re.compile(r"\$\{\{.*?\}\}")
"""An expression of GitHub, which holds spaces."""

_PART: Final = re.compile(
    r"(?:\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*'|\\.|[^\s;&|()\"'\\`])+|[;&|()\n`]", re.DOTALL
)
"""A word with its quoted parts, or a sign that ends a command."""

_ENDS: Final = frozenset(";&|()\n`")
_PYTHON: Final = re.compile(r"(?:python|pypy)[\d.]*")
_SHELL: Final = re.compile(r"bash|dash|ksh|sh|zsh")
_LAUNCHER: Final = re.compile(
    r"!|if|elif|then|else|do|while|until|\{|\.|source|exec|command|eval|time|env|nohup|nice|sudo"
    r"|timeout|setsid|stdbuf|xargs|xvfb-run|uv|poetry|pdm|hatch|pipenv|pixi|conda|mamba|run"
    r"|coverage"
)
"""A word behind which the program of the command still comes."""

_WITH_VALUE: Final = re.compile(
    r"-[CPXWoOksugwp]|--(?:chdir|default-index|directory|env-file|extra|group|index|kill-after"
    r"|no-extra|no-group|only-group|package|project|python|server-args|signal|unset|user|with"
    r"|with-editable|with-requirements)"
)
"""An option of a launcher that takes the next word."""

_NO_PROGRAM: Final = re.compile(r"\w+=.*|\$[\w{}?!@*:.-]*|[\d.]+[smhd]?|-.*", re.DOTALL)
"""An assignment, a variable alone, a number or an option."""

_CALLS: Final = re.compile(
    r"(?:check_)?call|check_output|get(?:status)?output|[Pp]open|run|split|system"
)
"""The functions of Python that take a command as one text, or word by word."""


def programs(commands: str) -> Iterator[str]:
    """Yield the programs that a text of shell commands starts.

    Parameters
    ----------
    commands : str
        The text without its remarks.

    Yields
    ------
    str
        A program or a script as the command names it, without quotes. A module of Python is
        the path of its file.
    """
    words: list[str] = []
    for part in (*_PART.findall(_EXPRESSION.sub("$", commands)), "\n"):
        if part in _ENDS:
            yield from _program(words)
            words = []
            continue
        words.append(re.sub(r"[\"']", "", part))
        if "$(" in part:
            yield from programs(words[-1].partition("$(")[2])


def _launches(name: str) -> bool:
    """Return whether the program comes behind this word."""
    return any(kind.fullmatch(name) for kind in (_LAUNCHER, _PYTHON, _SHELL))


def _program(words: Iterable[str]) -> Iterator[str]:
    """Yield the program of one command, or those of the text that it gives to a shell."""
    left = iter(words)
    launcher = ""
    for word in left:
        name = posixpath.basename(word)
        shell = _SHELL.fullmatch(launcher)
        if word == "-m":
            module = next(left, "")
            if not _LAUNCHER.fullmatch(module):
                yield module.replace(".", "/") + ".py"
                return
        elif re.fullmatch(r"-\w*n\w*", word) if shell else word == "-c":
            return  # A shell only reads the script, or a program is given as a text.
        elif _WITH_VALUE.fullmatch(word) and not (_PYTHON.fullmatch(launcher) and word == "-u"):
            next(left, "")
        elif _launches(name):
            launcher = name
        elif not _NO_PROGRAM.fullmatch(word):
            yield from programs(word) if re.search(r"\s", word) else (word,)
            return


def script_nodes(text: str) -> list[ast.AST]:
    """Return the parts of a Python script.

    Parameters
    ----------
    text : str
        The code.

    Returns
    -------
    list[ast.AST]
        The parts; none when Python cannot read the code.
    """
    try:
        return list(ast.walk(ast.parse(text)))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return []


def _word(node: ast.expr) -> str:
    """Return a word of a command; of a word that is put together, the part with a path."""
    match node:
        case ast.Constant(value=str(text)):
            return text
        case ast.Attribute(attr="executable"):
            return "python"
        case ast.List() | ast.Tuple() | ast.Dict() | ast.Set():
            return "?"
    parts = (part.value for part in ast.walk(node) if isinstance(part, ast.Constant))
    return next((part for part in parts if isinstance(part, str) and "/" in part), "?")


def script_commands(nodes: Iterable[ast.AST]) -> Iterator[tuple[list[str], bool]]:
    """Yield the commands that a Python script holds.

    Parameters
    ----------
    nodes : Iterable[ast.AST]
        The parts of the script.

    Yields
    ------
    tuple[list[str], bool]
        The words of a command, and whether it is one for certain: the script calls it, or it
        begins with a launcher or an interpreter. Another list may hold names of files.
    """
    for node in nodes:
        match node:
            case ast.Call(func=ast.Name(id=name) | ast.Attribute(attr=name), args=[first, *more]):
                if _CALLS.fullmatch(name):
                    words = (
                        first.elts if isinstance(first, ast.List | ast.Tuple) else [first, *more]
                    )
                    yield [*map(_word, words)], True
            case ast.List(elts=[first, *more]) | ast.Tuple(elts=[first, *more]):
                yield [*map(_word, [first, *more])], _launches(posixpath.basename(_word(first)))


def script_programs(nodes: Iterable[ast.AST]) -> Iterator[str]:
    """Yield the programs that a Python script starts.

    Parameters
    ----------
    nodes : Iterable[ast.AST]
        The parts of the script.

    Yields
    ------
    str
        A program or a script as the command names it. A command whose failure is thrown away
        gives none.
    """
    for words, certain in script_commands(nodes):
        if certain and enforced(" ".join(words)):
            yield from _program(words)
