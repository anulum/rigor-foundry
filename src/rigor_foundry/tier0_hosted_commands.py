# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what each hosted job of a repository runs
"""Return for each hosted job the commands whose failure ends it.

A job runs its steps, the local actions that they use, the Make targets that they call and
the scripts of the repository that any of these name, with the Make targets that a script
calls and the scripts that a Python script imports. A step that may fail, a job that may
fail and a command whose failure is thrown away with ``|| true`` prove nothing, so they are
left out. Nothing is executed: a command behind a condition of the shell counts like any other.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from functools import cache, cached_property
from typing import Final

from .tier0_make_recipes import recipes_run_by, with_included_files
from .tier0_view import Tier0View, evidence_text
from .workflow_yaml import WorkflowFormatError, WorkflowValue, parse_workflow_yaml

_SCRIPT: Final = re.compile(
    r"(?:\.github|bin|ci|formal|lean|proofs|scripts|tools)/(?:.+/)?[^/.]+(?:\.(?:bash|py|sh))?"
)
"""A script that a job can start; a test and a module of the package are none."""

_FAILURE_THROWN_AWAY: Final = re.compile(
    r"\|\|[ \t]*(?:true\b|echo\b|exit[ \t]+0\b|:(?![^\s;)]))", re.MULTILINE
)
_LISTED_WORDS: Final = re.compile(r"[\"'][ \t]*,\s*[\"']")
"""The seam between two words of a command that a Python script gives as a list."""

_LONG_TEXTS: Final = re.compile(r"(\"{3}|'{3}).*?\1", re.DOTALL)
"""The docstrings of a Python script, which describe commands and run none."""

_CALLS: Final = re.compile(
    r"(?:check_)?call|check_output|get(?:status)?output|[Pp]open|run|split|system"
)
"""The functions of Python that take a command as one text, or word by word."""

_FOLDER: Final = re.compile(r"\bcd[ \t]+[\"']?([\w./-]+)")
_WORD: Final = re.compile(r"[\w./-]+")
_MODULE: Final = re.compile(r"-m ([\w.]+)")
_ALWAYS: Final = frozenset({"true", "${{ true }}"})
_NEVER: Final = frozenset({"false", "${{ false }}"})


def hosted_jobs(view: Tier0View, *, python: bool = True) -> tuple[str, ...]:
    """Return what each hosted job runs, one text for each job.

    Parameters
    ----------
    view : Tier0View
        The repository.
    python : bool, default=True
        Whether the code of the Python scripts that a job starts belongs to its text. What such
        a script starts belongs to it in any case.

    Returns
    -------
    tuple[str, ...]
        The commands of the jobs, in the order of the workflows, with one command and its
        continuation on one line. A ``cd`` stands for the working directory of a step, and an
        action is one line with its inputs. A workflow that is not well-formed gives none.
    """
    makefile = with_included_files(
        evidence_text("Makefile", view.committed.show("Makefile")),
        lambda path: evidence_text(path, view.committed.show(path)),
    )
    scripts = _Scripts(view)
    return tuple(
        "\n".join(
            one.text
            for one in _all_it_starts([*map(scripts.commands, job)], makefile, scripts)
            if python or not one.python
        )
        for text in view.workflows.values()
        for job in _jobs(view, text)
    )


def _jobs(view: Tier0View, workflow: str) -> Iterator[list[str]]:
    """Yield the steps of each job that can end its workflow, one text for each."""
    try:
        document = parse_workflow_yaml(workflow).mapping()
        for job in document["jobs"].mapping().values():
            fields = job.mapping()
            if _may_fail(fields) or "steps" not in fields:
                continue
            folder = _default_folder(fields) or _default_folder(document)
            yield [*map(_enforced, _steps(view, fields["steps"], folder, frozenset()))]
    except (WorkflowFormatError, KeyError):
        return


def _may_fail(fields: Mapping[str, WorkflowValue]) -> bool:
    """Return whether a job or a step cannot end anything: it may fail, or it never runs."""
    soft, condition = fields.get("continue-on-error"), fields.get("if")
    return (soft is not None and soft.scalar().strip() in _ALWAYS) or (
        condition is not None and condition.scalar().strip() in _NEVER
    )


def _default_folder(fields: Mapping[str, WorkflowValue]) -> str:
    """Return the working directory that ``defaults`` gives to every step, or nothing."""
    for name in ("defaults", "run"):
        if name not in fields:
            return ""
        fields = fields[name].mapping()
    return fields["working-directory"].scalar() if "working-directory" in fields else ""


def _steps(
    view: Tier0View, steps: WorkflowValue, folder: str, inside: frozenset[str]
) -> Iterator[str]:
    """Yield the commands of steps, with those of the local actions that they use."""
    for step in steps.sequence():
        fields = step.mapping()
        if _may_fail(fields):
            continue
        if "run" in fields:
            own = fields.get("working-directory")
            place = folder if own is None else own.scalar()
            goes = f"cd {place}\n" if place else ""
            yield goes + evidence_text("step.sh", fields["run"].scalar())
        elif "uses" in fields:
            action = fields["uses"].scalar()
            given = fields["with"].mapping() if "with" in fields else {}
            inputs = (f"{key}: {' '.join(value.scalar().split())}" for key, value in given.items())
            yield " ".join([f"uses: {action}", *inputs])
            yield from _local_action(view, action, inside)


def _local_action(view: Tier0View, action: str, inside: frozenset[str]) -> Iterator[str]:
    """Yield the commands of a composite action of the repository; one never uses itself."""
    if not action.startswith("./") or action in inside:
        return
    for name in ("action.yml", "action.yaml"):
        path = posixpath.normpath(f"{action}/{name}")
        if path in view.committed.files:
            runs = parse_workflow_yaml(view.committed.show(path)).mapping()["runs"].mapping()
            if "steps" in runs:
                yield from _steps(view, runs["steps"], "", inside | {action})


def _enforced(commands: str) -> str:
    """Return the commands on one line each, without those whose failure is thrown away."""
    lines = re.sub(r"\\\n[ \t]*", " ", commands).split("\n")
    return "\n".join(line for line in lines if not _FAILURE_THROWN_AWAY.search(line))


@dataclass(frozen=True)
class _Commands:
    """The text of one step, one line of a recipe or one script, and what it starts."""

    text: str
    named: frozenset[str] = frozenset()
    """The scripts that it names by their path or as a module, or that it imports."""

    words: frozenset[str] = frozenset()
    """The words that name a script to somebody who stands in the right folder."""

    folders: frozenset[str] = frozenset()
    """The folders into which it goes."""

    makes: str = ""
    """The lines that may call Make."""

    python: bool = False
    """Whether the text is the code of a Python script."""


@dataclass(frozen=True)
class _Scripts:
    """The scripts that a job of a repository can start.

    Many jobs start the same scripts, so what a text says about them is found once for each
    text and not again for each job.
    """

    view: Tier0View

    @cached_property
    def commands(self) -> Callable[[str], _Commands]:
        """Return the reader of a text of commands, which keeps its answers."""
        return cache(self._commands)

    @cached_property
    def read(self) -> Callable[[str], _Commands]:
        """Return the reader of a script by its path, which keeps its answers."""
        return cache(self._script)

    @cached_property
    def _known(self) -> frozenset[str]:
        """Return the paths of the scripts."""
        return frozenset(path for path in self.view.committed.files if _SCRIPT.fullmatch(path))

    @cached_property
    def _top(self) -> frozenset[str]:
        """Return the names at the top of the repository."""
        return frozenset(path.partition("/")[0] for path in self.view.committed.files)

    @cached_property
    def _modules(self) -> dict[str, str]:
        """Return the scripts by their name as a module."""
        return {path.removesuffix(".py").replace("/", "."): path for path in self._known}

    @cached_property
    def _inside(self) -> frozenset[str]:
        """Return each path as it is written from every folder above the script."""
        parts = [path.split("/") for path in self._known]
        return frozenset("/".join(path[n:]) for path in parts for n in range(1, len(path)))

    def _path(self, word: str) -> str:
        """Return a path as it stands in the repository.

        What stands in front of it is the folder of the checkout, often a variable. A path
        that begins with a folder of the repository has nothing in front.
        """
        while "/" in word and word.partition("/")[0] not in self._top:
            word = word.partition("/")[2]
        return word

    def _commands(self, text: str) -> _Commands:
        """Return a text with what it says about the scripts.

        A single word without an ending is a program of the system or an argument. Only with
        ``./`` in front it is a script.
        """
        words = frozenset(found[0] for found in _WORD.finditer(text))
        paths = [word for word in words if "/" in word or word.endswith((".bash", ".py", ".sh"))]
        modules = (self._modules.get(found[1], "") for found in _MODULE.finditer(text))
        return _Commands(
            text,
            self._known.intersection((*map(self._path, paths), *modules)),
            self._inside.intersection(word.removeprefix("./") for word in paths),
            frozenset(posixpath.normpath(folder) for folder in _FOLDER.findall(text)),
            "\n".join(line for line in text.split("\n") if "make" in line.lower()),
        )

    def _script(self, path: str) -> _Commands:
        """Return the commands of a script; a file without an ending needs a ``#!`` line."""
        text = self.view.committed.show(path)
        if path.endswith(".py"):
            code = _LISTED_WORDS.sub(" ", _LONG_TEXTS.sub("", evidence_text(path, text)))
            told = self._commands(code)
            nodes = _nodes(text)
            named = told.named | self._known.intersection(_imported_by(path, nodes))
            makes = "\n".join(_commands_in(nodes))
            return _Commands(code, named, told.words, told.folders, makes, python=True)
        if not path.endswith((".bash", ".sh")) and not text.startswith("#!"):
            return _Commands("")
        return self._commands(_enforced(evidence_text(path, text)))

    def started_by(self, one: _Commands, folders: frozenset[str]) -> frozenset[str]:
        """Return the scripts that a text starts for somebody who stands in the folders."""
        return one.named | self._known.intersection(
            f"{folder}/{word}" for folder in folders for word in one.words
        )


def _all_it_starts(steps: list[_Commands], makefile: str, scripts: _Scripts) -> list[_Commands]:
    """Return the steps of a job with the recipes and the scripts that they start.

    A script may start Make, a recipe may start a script, and a Python script may import
    another one, so they are looked for until nothing new is found. A script stands in the
    folders of whoever starts it.
    """
    begun: dict[str, frozenset[str]] = {}
    while True:
        makes = "\n".join(one.makes for one in (*steps, *map(scripts.read, begun)))
        recipes = _enforced(recipes_run_by(makes, makefile)).split("\n")
        first = [*steps, *map(scripts.commands, recipes)]
        found: dict[str, frozenset[str]] = {}
        for one, folders in [
            *((one, one.folders) for one in first),
            *((scripts.read(path), folders) for path, folders in begun.items()),
        ]:
            for path in scripts.started_by(one, folders):
                found[path] = found.get(path, scripts.read(path).folders) | folders
        if found == begun:
            return [*first, *map(scripts.read, sorted(begun))]
        begun = found


def _nodes(text: str) -> list[ast.AST]:
    """Return the parts of a Python script; one that Python cannot read has none."""
    try:
        return list(ast.walk(ast.parse(text)))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return []


def _commands_in(nodes: list[ast.AST]) -> Iterator[str]:
    """Yield the commands of a Python script: its lists of words, and what it gives to a shell."""
    for node in nodes:
        match node:
            case ast.List(elts=words) | ast.Tuple(elts=words):
                pass
            case ast.Call(func=ast.Name(id=name) | ast.Attribute(attr=name), args=words) if (
                _CALLS.fullmatch(name)
            ):
                pass
            case _:
                continue
        yield " ".join(
            word.value if isinstance(word, ast.Constant) and isinstance(word.value, str) else "?"
            for word in words
        )


def _imported_by(path: str, nodes: list[ast.AST]) -> Iterator[str]:
    """Yield where a Python script can find its modules: beside itself, or from the top folder."""
    for node in nodes:
        match node:
            case ast.Import(names=names):
                modules = [name.name for name in names]
            case ast.ImportFrom(module=package, names=names):
                modules = [package or "", *(f"{package or ''}.{name.name}" for name in names)]
            case _:
                continue
        for module in modules:
            file = f"{module.strip('.').replace('.', '/')}.py"
            yield from (file, posixpath.join(posixpath.dirname(path), file))
