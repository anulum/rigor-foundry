# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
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
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Final

from .python_syntax import parse_python
from .tier0_make_recipes import enforced

_EXPRESSION: Final = re.compile(r"\$\{\{.*?\}\}")
"""An expression of GitHub, which holds spaces."""

_PART: Final = re.compile(
    r"(?:\"(?:\\.|[^\"\\\n])*\"|'[^'\n]*'|\\.|[^\s;&|()\"'\\`])+|[;&|()\n`]", re.DOTALL
)
"""A word with its quoted parts, or a sign that ends a command."""

COMMAND_ENDS: Final = frozenset(";&|()\n`")
"""The signs that end a command."""

_PYTHON: Final = re.compile(r"(?:python|pypy)[\d.]*")
_NODE: Final = re.compile(r"node(?:js)?|tsx|ts-node")
_SHELL: Final = re.compile(r"bash|dash|ksh|sh|zsh")
_LAUNCHER: Final = re.compile(
    r"!|if|elif|then|else|do|while|until|\{|\.|source|exec|command|eval|time|env|nohup|nice|sudo"
    r"|timeout|setsid|stdbuf|xargs|xvfb-run|uv|poetry|pdm|hatch|pipenv|pixi|conda|mamba|run"
    r"|coverage|bunx|c8|corepack|cross-env|npx|nyc"
)
"""A word behind which the program of the command still comes."""

_LETTERS: Final[Mapping[str, str]] = {
    "c8": "cnorx",
    "conda": "np",
    "env": "Cu",
    "exec": "a",
    "hatch": "ep",
    "mamba": "np",
    "nice": "n",
    "node": "Cr",
    "npx": "p",
    "nyc": "enrtx",
    "pdm": "kp",
    "pixi": "empsw",
    "poetry": "CP",
    "python": "WX",
    "sh": "Oo",
    "stdbuf": "eio",
    "sudo": "CDRTUghprtu",
    "time": "of",
    "timeout": "ks",
    "uv": "CPfipw",
    "xargs": "EILPadns",
    "xvfb-run": "efnpsw",
}
"""The options of one letter that take the next word, for each launcher."""

_WORDS: Final = re.compile(
    r"adjustment|arg-file|auth-file|cache-dir|chdir|chroot|close-from|command-timeout"
    r"|concurrency|config|config-file|context|cwd|data-dir|data-file|default-index"
    r"|delimiter|directory|env|env-file|environment|error|error-file|exclude|exclude-newer|extra"
    r"|extra-index-url|find-links|format|group|host|import|include|index|index-url|init-file"
    r"|input|kill-after|loader|manifest-path|max-args|max-chars|max-procs|name|no-extra|no-group"
    r"|omit|only-group|other-user|output|package|platform|prefix|prerelease|project|prompt"
    r"|python|python-platform|rcfile|reporter|require|resolution|role|server-args|server-num"
    r"|signal|skip|source|type|unset|user|wait|with|with-editable|with-requirements|working-dir"
    r"|workspace|xauth-protocol"
)
"""The long options of these launchers that take the next word."""

_READS_ONLY: Final[Mapping[str, str]] = {
    "": r"-c",
    "command": r"-\w*[Vv]\w*",
    "node": r"-[cep]|--check|--eval|--print",
    "python": r"-\w*c",
    "sh": r"-\w*n\w*",
}
"""The option behind which a launcher starts no script: it looks at one, or has a text to run."""

_NO_PROGRAM: Final = re.compile(r"\w+=.*|\$[\w{}?!@*:.-]*|[\d.]+[smhd]?|[-+].*", re.DOTALL)
"""An assignment, a variable alone, a number or an option."""

_CALLS: Final = re.compile(
    r"(?:check_)?call|check_output|get(?:status)?output|[Pp]open|run|system"
)
"""The functions of Python that take a command as one text, or word by word."""

_VARIABLE: Final = re.compile(r"\$\{?(\w+)\}?")

_SIGN: Final = re.compile(r"[;&|()\n`]")
"""A sign that ends a command for a shell."""


def words_and_signs(commands: str) -> Iterator[str]:
    """Yield the words of a text of shell commands, and the signs that end a command.

    Parameters
    ----------
    commands : str
        The text without its remarks.

    Yields
    ------
    str
        A word with its quotes, or one of :data:`COMMAND_ENDS`. An expression of GitHub is a
        ``$``, and the last one is a sign.
    """
    yield from _PART.findall(_EXPRESSION.sub("$", commands))
    yield "\n"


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
    for part in words_and_signs(commands):
        if part in COMMAND_ENDS:
            yield from program_of(words)
            words = []
            continue
        words.append(re.sub(r"[\"']", "", part))
        if "$(" in part:
            yield from programs(words[-1].partition("$(")[2])


def _launcher(word: str) -> str:
    """Return the launcher that a word names, one name for each kind, or nothing.

    A variable stands for the launcher whose name it has, such as ``$pixi`` or ``$PYTHON``.
    """
    name = posixpath.basename(word)
    if variable := _VARIABLE.fullmatch(name):
        name = variable[1].lower()
    for launcher, names in (("python", _PYTHON), ("sh", _SHELL), ("node", _NODE)):
        if names.fullmatch(name):
            return launcher
    return name if _LAUNCHER.fullmatch(name) else ""


def _takes_a_word(launcher: str, option: str) -> bool:
    """Return whether an option takes the next word; letters may stand in front of the last."""
    if option.startswith("--"):
        return _WORDS.fullmatch(option[2:]) is not None
    letters = _LETTERS.get(launcher, "")
    return bool(letters and re.fullmatch(rf"[-+][^\W{letters}]*[{letters}]", option))


def program_of(words: Iterable[str]) -> Iterator[str]:
    """Yield the program of one command, or those of the text that it gives to a shell.

    Parameters
    ----------
    words : Iterable[str]
        The words of the command without their quotes.

    Yields
    ------
    str
        The program behind the launchers, as :func:`programs` names it.
    """
    left = iter(words)
    launcher = ""
    for word in left:
        if _takes_a_word(launcher, word):
            next(left, "")
        elif re.fullmatch(_READS_ONLY.get(launcher, r"(?!)"), word):
            return
        elif launcher != "sh" and re.fullmatch(r"-\w*m", word):
            module = next(left, "")
            if not _LAUNCHER.fullmatch(module):
                yield module.replace(".", "/") + ".py"
                return
            launcher = module
        elif begun := _launcher(word):
            # ``run`` belongs to the launcher in front of it, whose options go on.
            launcher = launcher if begun == "run" else begun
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
        return list(ast.walk(parse_python(text)))
    except SyntaxError:
        return []


def _word(node: ast.expr) -> str:
    """Return a word of a command; of a word that is put together, the part with a path."""
    match node:
        case ast.Constant(value=str(text)):
            return text
        case ast.Attribute(attr="executable"):
            return "python"
        case ast.Name(id=name) if _PYTHON.fullmatch(name.lower()):
            return "python"
        case ast.List() | ast.Tuple() | ast.Dict() | ast.Set():
            return "?"
    parts = (part.value for part in ast.walk(node) if isinstance(part, ast.Constant))
    return next((part for part in parts if isinstance(part, str) and "/" in part), "?")


def as_line(words: Sequence[str]) -> str:
    """Return the words of a command that a Python script holds as one line.

    Parameters
    ----------
    words : Sequence[str]
        The words. A single one is a text for a shell.

    Returns
    -------
    str
        The line. A sign that ends a command, such as ``|``, is only text in a word of a list,
        so a question mark stands for it. A shell among the words reads it as a sign.
    """
    if len(words) > 1 and "sh" not in map(_launcher, words):
        words = [_SIGN.sub("?", word) for word in words]
    return " ".join(words)


def _calls_a_command(function: ast.expr) -> bool:
    """Return whether a function takes a command; the ``split`` of a text takes none."""
    match function:
        case ast.Attribute(value=owner, attr="split"):
            return isinstance(owner, ast.Name) and owner.id == "shlex"
        case ast.Name(id=name) | ast.Attribute(attr=name):
            return _CALLS.fullmatch(name) is not None
    return False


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
            case ast.Call(func=function, args=[first, *more]) if _calls_a_command(function):
                words = first.elts if isinstance(first, ast.List | ast.Tuple) else [first, *more]
                yield [*map(_word, words)], True
            case ast.List(elts=[first, *more]) | ast.Tuple(elts=[first, *more]):
                yield [*map(_word, [first, *more])], bool(_launcher(_word(first)))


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
        if certain and enforced(as_line(words)):
            yield from program_of(words)
