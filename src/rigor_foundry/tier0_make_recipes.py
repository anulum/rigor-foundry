# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — recipes that a workflow runs through Make
"""Read which recipes of a Makefile a workflow runs.

A workflow whose step is ``make ci`` runs what the recipe of ``ci`` holds, so the rows that
ask what the hosted runs do have to read that recipe as well. The reader follows the named
targets, their prerequisites and the targets that a recipe calls itself. It knows plain and
static pattern rules, variables that are set above their use, and the files that the
Makefile includes by name. Implicit rules, functions and calls for another directory or file
stay unread, so a practice can be missed there. Both branches of a condition are read, and a
value that the call sets is not used. A target is not followed when the failure of its call is
thrown away.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

LONGEST_EXPANSION: Final = 1_000_000
"""The most characters that all variables of one Makefile put in; later ones stay as written."""

_ASSIGNMENT = re.compile(r"(?:(?:export|override)[ \t]+)*([\w.-]+)[ \t]*([?+]|::?)?=(.*)")
_RULE = re.compile(r"([^:=]+):([^=;]*)(?:;(.*))?")
_CONDITION = re.compile(r"(?:ifn?def|ifn?eq|else|endif)\b.*|")
_VARIABLE = re.compile(r"\$(?:\$|\(([\w.-]+)\)|\{([\w.-]+)\})")
_CALL = re.compile(
    r"(?:^|run:|[;&|(\[]|\b(?:then|do|else|sudo|env|time)[ \t])[ \t]*[\"']?"
    r"(?:\w++=(?:[^\s;&|()\"']|\"[^\"\n]*\"|'[^'\n]*')*+[ \t]++)*+"
    r"(?:(?:/(?:[\w.-]++/)*+)?make|\$[({]MAKE[)}])(?![^\s;&|)\"'])([^\n;&|)\]<>]*)",
    re.MULTILINE,
)
_FAILURE_THROWN_AWAY = re.compile(r"\|\|[ \t]*(?:true\b|echo\b|exit[ \t]+0\b|:(?![^\s;)]))")
_INCLUDE = re.compile(r"^[-s]?include[ \t](.*)", re.MULTILINE)
_ANOTHER_MAKEFILE = ("-C", "-f", "--directory", "--file", "--makefile", "--eval")


@dataclass
class _Rule:
    """The prerequisites and the recipe lines that one rule gives to its targets."""

    prerequisites: list[str] = field(default_factory=list)
    recipe: list[str] = field(default_factory=list)


@dataclass
class _Variables:
    """The variables read so far, and how many characters they may still put in."""

    values: dict[str, str] = field(default_factory=dict)
    left: int = LONGEST_EXPANSION

    def set(self, name: str, operator: str | None, value: str) -> None:
        """Set a variable as ``=`` (operator ``None``), ``:=``, ``::=``, ``?=`` or ``+=`` does."""
        if name in self.values and operator == "?":
            return
        if name in self.values and operator == "+":
            value = f"$({name}) {value}"
        self.values[name] = " ".join(self.expand(value).split())

    def expand(self, text: str) -> str:
        """Put the variables into a text; an unknown one, or one too long, stays as written."""
        names = [found[1] or found[2] for found in _VARIABLE.finditer(text)]
        length = sum(len(self.values.get(name, "")) for name in names)
        if length > self.left:
            return text
        self.left -= length
        return _VARIABLE.sub(self._value, text)

    def _value(self, reference: re.Match[str]) -> str:
        """Return what stands for one reference; two dollar signs are one."""
        name = reference[1] or reference[2]
        return self.values.get(name, reference[0]) if name else "$"


def _parsed(makefile: str) -> tuple[dict[str, list[_Rule]], str]:
    """Return the rules of a Makefile by their target, and the goal of a call without one."""
    variables = _Variables()
    rules: dict[str, list[_Rule]] = {}
    current = _Rule()
    first = ""
    for written in re.sub(r"\\\n[ \t]*", " ", makefile).split("\n"):
        line = written.strip()
        if written.startswith("\t"):
            command = line.lstrip("@+-")
            # Make goes on after a failure of a line with this sign in front.
            soft = " || true" if "-" in line[: -len(command) or None] else ""
            current.recipe.append(variables.expand(command) + soft)
        elif assigned := _ASSIGNMENT.fullmatch(line):
            current = _Rule()
            variables.set(assigned[1], assigned[2], assigned[3])
        elif found := _RULE.fullmatch(line):
            current = _Rule(variables.expand(found[2]).split())
            current.recipe += [variables.expand(found[3])] if found[3] else []
            targets = variables.expand(found[1]).split()
            for target in targets:
                rules.setdefault(target, []).append(current)
            named = (name for name in targets if not name.startswith(".") and "%" not in name)
            first = first or next(named, "")
        elif not _CONDITION.fullmatch(line):
            current = _Rule()
    return rules, variables.values.get(".DEFAULT_GOAL", first)


def enforced(commands: str) -> str:
    """Return commands without those whose failure is thrown away.

    Parameters
    ----------
    commands : str
        A text of shell commands.

    Returns
    -------
    str
        The others, one with its continuation on one line. A command such as ``test || true``
        ends no job, so it proves nothing.
    """
    lines = re.sub(r"\\\n[ \t]*", " ", commands).split("\n")
    return "\n".join(line for line in lines if not _FAILURE_THROWN_AWAY.search(line))


def _called_targets(commands: str, default: str) -> list[str]:
    """Return the targets that a text of commands makes in the repository's own Makefile."""
    called: list[str] = []
    for call in _CALL.finditer(enforced(commands)):
        words = call[1].replace('"', " ").replace("'", " ").split()
        if any(word.startswith(_ANOTHER_MAKEFILE) for word in words):
            continue
        targets = [word for word in words if not word.startswith("-") and "=" not in word]
        called.extend(targets or [default])
    return called


def with_included_files(makefile: str, read: Callable[[str], str]) -> str:
    """Return a Makefile with the text of the files that it includes in their place.

    Parameters
    ----------
    makefile : str
        The text of the Makefile without its remarks.
    read : Callable[[str], str]
        Gives the text of a file by its path, empty for one that does not exist.

    Returns
    -------
    str
        The text with each included file once. What such a file includes itself stays out.
    """
    seen: set[str] = set()

    def texts(line: re.Match[str]) -> str:
        new = [name for name in dict.fromkeys(line[1].split()) if name not in seen]
        seen.update(new)
        return "\n".join(read(name) for name in new)

    return _INCLUDE.sub(texts, makefile)


def recipes_run_by(commands: str, makefile: str) -> str:
    """Return the recipe lines that a text of commands runs through Make.

    Parameters
    ----------
    commands : str
        The workflows and local actions, or any other text that holds commands.
    makefile : str
        The text of the repository's Makefile without its remarks.

    Returns
    -------
    str
        One command on each line, with known variables replaced and without the signs
        ``@``, ``-`` and ``+`` in front; empty when no target is made. Behind a command that
        had a ``-`` stands ``|| true``, which says the same. A recipe that several targets
        share is given once.
    """
    rules, default = _parsed(makefile)
    waiting = _called_targets(commands, default)
    lines: list[str] = []
    for target in waiting:
        for rule in rules.pop(target, []):
            recipe = "\n".join(rule.recipe)
            lines.extend(rule.recipe)
            waiting += [*rule.prerequisites, *_called_targets(recipe, default)]
            rule.recipe, rule.prerequisites = [], []
    return "\n".join(lines)
