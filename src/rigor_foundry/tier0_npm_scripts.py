# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the scripts of a package.json that a command starts
"""Return what a command runs through npm, pnpm, Yarn or Bun.

``npm run lint`` names a script of the ``package.json`` in its folder, and that script can name
others. ``pnpm exec vitest`` and ``pnpm vitest`` start a program of the package directly. The
folder is the one into which the commands went, or the one that an option names; a package can
be chosen by its name too. A folder that only a variable names is taken for the top of the
repository. Nothing is executed.
"""

from __future__ import annotations

import fnmatch
import posixpath
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from .jcs import load_json_document
from .tier0_make_recipes import enforced
from .tier0_repository import CommittedTree
from .tier0_source import path_exclusion
from .tier0_started_programs import COMMAND_ENDS, program_of, words_and_signs

_MANAGERS: Final = frozenset({"bun", "npm", "pnpm", "yarn"})
_FOLDER_OPTIONS: Final = frozenset({"--cwd", "--dir", "--prefix", "-C"})
_PACKAGE_OPTIONS: Final = frozenset({"--filter", "--workspace", "-F"})
_EVERY_PACKAGE: Final = frozenset({"--recursive", "--workspaces", "-r", "-ws"})
_RUN: Final = frozenset({"run", "run-script"})
_START_A_PROGRAM: Final = frozenset({"dlx", "exec", "x"})
_SCRIPTS: Final[Mapping[str, str]] = {"start": "start", "t": "test", "test": "test"}
"""The commands that are the name of a script themselves."""

_OWN_COMMANDS: Final = re.compile(
    r"add|audit|ci|config|dedupe|deploy|fetch|i|import|info|init|install|link|list|ls|outdated"
    r"|pack|patch|prune|publish|rebuild|remove|root|store|up|update|upgrade|version|why|"
)
"""What a manager does itself, where another word can be a script or a program."""

_A_VARIABLE: Final = re.compile(r"\$[^/]*/?")
_WITH_ITS_KIN: Final = re.compile(r"^\.{3}\^?|\^?\.{3}$")
"""What pnpm takes beside a name for the packages that it needs, or that need it."""


@dataclass(frozen=True)
class NpmPackage:
    """What one ``package.json`` says about its scripts."""

    name: str
    scripts: Mapping[str, str]


def npm_packages(committed: CommittedTree) -> dict[str, NpmPackage]:
    """Return the packages of a repository by their folder.

    Parameters
    ----------
    committed : CommittedTree
        The repository.

    Returns
    -------
    dict[str, NpmPackage]
        The folder of each first-party ``package.json``, ``.`` for the top, and its scripts. A
        file that is not well-formed has none.
    """
    return {
        posixpath.dirname(path) or ".": _package(committed.show(path))
        for path in committed.files
        if posixpath.basename(path) == "package.json" and path_exclusion(path) is None
    }


def _package(text: str) -> NpmPackage:
    """Return the name and the scripts of a manifest."""
    try:
        manifest = load_json_document(text.encode(), label="package.json")
    except ValueError:
        manifest = None
    fields = manifest if isinstance(manifest, dict) else {}
    scripts = fields.get("scripts")
    lines = scripts.items() if isinstance(scripts, dict) else ()
    return NpmPackage(
        str(fields.get("name", "")),
        {name: line for name, line in lines if isinstance(line, str)},
    )


def npm_scripts_run_by(commands: str, packages: Mapping[str, NpmPackage]) -> str:
    """Return the commands that a text runs through the scripts of its packages.

    Parameters
    ----------
    commands : str
        A text of shell commands without its remarks.
    packages : Mapping[str, NpmPackage]
        The packages by their folder, as :func:`npm_packages` gives them.

    Returns
    -------
    str
        For each script a ``cd`` into the folder of its package and its commands; empty when
        none is started. A script whose failure is thrown away is left out, and each is given
        once.
    """
    found: dict[str, None] = {}
    waiting = [(".", commands)]
    for folder, text in waiting:
        for place, words in _commands(folder, text):
            for target, line in _started(place, words, packages):
                told = f"cd {target}\n{enforced(line)}"
                if told not in found:
                    found[told] = None
                    waiting.append((target, enforced(line)))
    return "\n".join(found)


def _commands(folder: str, text: str) -> Iterator[tuple[str, list[str]]]:
    """Yield the words of each command with the folder in which it runs."""
    places, words = [folder], list[str]()
    for part in words_and_signs(text):
        if part not in COMMAND_ENDS:
            words.append(re.sub(r"[\"']", "", part))
            continue
        if words[:1] == ["cd"]:
            places[-1] = _inside(places[-1], words[-1])
        elif words:
            yield places[-1], words
        words = []
        if part == "(":
            places.append(places[-1])
        elif part == ")" and len(places) > 1:
            places.pop()


def _inside(folder: str, word: str) -> str:
    """Return the folder that a word names for somebody who stands in another one."""
    if word.startswith("$"):
        folder, word = ".", _A_VARIABLE.sub("", word, count=1)
    return posixpath.normpath(posixpath.join(folder, word))


@dataclass
class _Call:
    """One call of a manager: where it looks for the package, and what it shall do."""

    folder: str
    wanted: list[str] = field(default_factory=list)
    words: list[str] = field(default_factory=list)

    def targets(self, packages: Mapping[str, NpmPackage]) -> list[str]:
        """Return the folders of the packages that the call is about."""
        if not self.wanted:
            return [self.folder]
        named = [_WITH_ITS_KIN.sub("", word) for word in self.wanted]
        folders = {_inside(self.folder, word) for word in named}
        return [
            folder
            for folder, package in packages.items()
            if folder in folders or any(fnmatch.fnmatchcase(package.name, one) for one in named)
        ]


def _read(folder: str, manager: str, words: Sequence[str]) -> _Call:
    """Return a call without the options of the manager.

    npm takes its own options up to ``--``. The others take them up to the name of the script
    or the program, and what follows belongs to that.
    """
    call, left = _Call(folder), iter(words)
    for word in left:
        named = 2 if call.words and call.words[0] in _RUN | _START_A_PROGRAM else 1
        if word == "--" or (manager != "npm" and len(call.words) >= named):
            call.words += [*left] if word == "--" else [word, *left]
            break
        option, _, value = word.partition("=")
        if option in _FOLDER_OPTIONS:
            call.folder = _inside(folder, value or next(left, ""))
        elif option in _PACKAGE_OPTIONS or (manager, option) == ("npm", "-w"):
            call.wanted.append(value or next(left, ""))
        elif option in _EVERY_PACKAGE:
            call.wanted.append("*")
        elif not word.startswith("-"):
            call.words.append(word)
    return call


def _wanted(manager: str, words: Sequence[str]) -> tuple[str, list[str], str]:
    """Return the script that a call names with its arguments, or the program that it starts."""
    first, *more = words or [""]
    if first in _RUN:
        return (more or [""])[0], more[1:], ""
    if first in _START_A_PROGRAM:
        return "", [], " ".join(more)
    if first in _SCRIPTS:
        return _SCRIPTS[first], more, ""
    if manager == "npm" or _OWN_COMMANDS.fullmatch(first):
        return "", [], ""
    return first, more, " ".join([first, *more])


def _started(
    folder: str, words: Sequence[str], packages: Mapping[str, NpmPackage]
) -> Iterator[tuple[str, str]]:
    """Yield the folder and the text of each script or program that a command starts."""
    at = next((n for n, one in enumerate(words) if posixpath.basename(one) in _MANAGERS), None)
    if at is None or [*program_of(words[: at + 1])] != [words[at]]:
        return
    manager = posixpath.basename(words[at])
    call = _read(folder, manager, words[at + 1 :])
    name, arguments, program = _wanted(manager, call.words)
    for target in call.targets(packages):
        scripts = packages[target].scripts if target in packages else {}
        if name in scripts:
            yield target, " ".join([scripts[name], *arguments])
            if manager == "npm":
                around = (f"pre{name}", f"post{name}")
                yield from ((target, scripts[one]) for one in around if one in scripts)
        elif program:
            yield target, program
