# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what each hosted job of a repository runs
"""Return for each hosted job the commands whose failure ends it.

A job runs its steps, the local actions that they use, the Make targets, the Pixi tasks and
the scripts of a ``package.json`` that they call and the scripts of the repository that any
of these name, with the targets and tasks that a script calls and the scripts that a Python
script imports. A step that may fail, a job that may fail and a command whose failure is
thrown away with ``|| true`` prove nothing, so they are left out. Nothing is executed: a
command behind a condition of the shell counts like any other.
"""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from functools import cache, cached_property
from typing import Final
from weakref import WeakKeyDictionary

from .tier0_make_recipes import enforced, recipes_run_by, with_included_files
from .tier0_node_scripts import node_commands
from .tier0_npm_scripts import NpmPackage, npm_packages, npm_scripts_run_by
from .tier0_pixi_tasks import pixi_manifest, tasks_run_by
from .tier0_source import path_exclusion
from .tier0_started_programs import (
    as_line,
    programs,
    script_commands,
    script_nodes,
    script_programs,
)
from .tier0_view import Tier0View, evidence_text
from .workflow_yaml import WorkflowFormatError, WorkflowValue, parse_workflow_yaml

_SCRIPT: Final = re.compile(
    r"(?:\.github|bin|ci|formal|lean|proofs|scripts|tools)/(?:.+/)?[^/.]+(?:\.(?:bash|py|sh))?"
)
"""A script that a job can start; a test and a module of the package are none."""

_NODE_SCRIPT: Final = re.compile(
    r"(?:.+/)?(?:\.github|bin|ci|scripts|tools)/(?:.+/)?[^/]+\.[cm]?[jt]s"
)
"""A script of Node, which often lies in the folder of its package."""

_LISTED_WORDS: Final = re.compile(r"[\"'][ \t]*,\s*[\"']")
"""The seam between two words of a command that a Python script gives as a list."""

_LONG_TEXTS: Final = re.compile(r"(\"{3}|'{3}).*?\1", re.DOTALL)
"""The docstrings of a Python script, which describe commands and run none."""

_A_FILE: Final = re.compile(r"\.(?:bash|py|sh|[cm]?[jt]s)$")
_MAY_CALL: Final = re.compile(r"make|pixi", re.IGNORECASE)
_FOLDER: Final = re.compile(r"\bcd[ \t]+[\"']?([\w./-]+)")
_ELSEWHERE: Final = frozenset({".venv", "venv", "usr", "opt", "node_modules"})
"""Folders of programs that are not the repository's own."""

_ALWAYS: Final = frozenset({"true", "${{ true }}"})
_NEVER: Final = frozenset({"false", "${{ false }}"})


def hosted_jobs(view: Tier0View, *, python: bool = True) -> tuple[str, ...]:
    """Return what each hosted job runs, one text for each job.

    Parameters
    ----------
    view : Tier0View
        The repository.
    python : bool, default=True
        Whether the code of the Python scripts that a job starts belongs to its text. Without it
        the commands that the script calls stand there, and ``python`` with each script that it
        imports. What the script starts belongs to the text in any case.

    Returns
    -------
    tuple[str, ...]
        The commands of the jobs, in the order of the workflows, with one command and its
        continuation on one line. A ``cd`` stands for the working directory of a step, and an
        action is one line with its inputs. A workflow that is not well-formed gives none.
    """
    return tuple(
        "\n".join(one.text if python or one.runs is None else one.runs for one in commands)
        for commands, _ in _walked(view)
    )


def hosted_scripts(view: Tier0View) -> frozenset[str]:
    """Return the scripts of the repository that its hosted jobs start.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    frozenset[str]
        The path of each script that the text of a job in :func:`hosted_jobs` holds.
    """
    return frozenset(path for _, scripts in _walked(view) for path in scripts)


def hosted_commands(view: Tier0View) -> str:
    """Return what the hosted jobs run, without the code of their Python scripts.

    Parameters
    ----------
    view : Tier0View
        The repository.

    Returns
    -------
    str
        The commands of all jobs. Many jobs start the same scripts, so each line is given once.
    """
    jobs = hosted_jobs(view, python=False)
    return "\n".join(dict.fromkeys(line for job in jobs for line in job.split("\n")))


def _walked(view: Tier0View) -> list[tuple[list[_Commands], frozenset[str]]]:
    """Return for each hosted job everything that it runs, and the scripts among it.

    Several rows ask for it, and a view never changes, so the jobs are read once for each.
    """
    if view not in _WALKED:
        _WALKED[view] = [*_walk(view)]
    return _WALKED[view]


def _walk(view: Tier0View) -> Iterator[tuple[list[_Commands], frozenset[str]]]:
    """Yield what :func:`_walked` keeps."""
    committed = view.committed
    makefile = with_included_files(
        evidence_text("Makefile", committed.show("Makefile")),
        lambda path: evidence_text(path, committed.show(path)),
    )
    manifest = pixi_manifest(committed.show("pixi.toml"), committed.show("pyproject.toml"))
    scripts = _Scripts(view)

    def called(calls: str) -> list[str]:
        tasks = tasks_run_by(calls, manifest)
        recipes = enforced(recipes_run_by(f"{calls}\n{tasks}", makefile))
        return [*tasks.split("\n"), *recipes.split("\n")]

    for text in view.workflows.values():
        for job in _jobs(view, text):
            yield _all_it_starts([*map(scripts.commands, job)], called, scripts)


def _jobs(view: Tier0View, workflow: str) -> Iterator[list[str]]:
    """Yield the steps of each job that can end its workflow, one text for each."""
    try:
        document = parse_workflow_yaml(workflow).mapping()
        for job in document["jobs"].mapping().values():
            fields = job.mapping()
            if _may_fail(fields) or "steps" not in fields:
                continue
            folder = _default_folder(fields) or _default_folder(document)
            yield [*map(enforced, _steps(view, fields["steps"], folder, frozenset()))]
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


@dataclass(frozen=True)
class _Commands:
    """The text of one step, one line of a recipe or one script, and what it starts."""

    text: str
    named: frozenset[str] = frozenset()
    """The scripts that it starts by their path or as a module, or that it imports."""

    words: frozenset[str] = frozenset()
    """The words that start a script for somebody who stands in the right folder."""

    folders: frozenset[str] = frozenset()
    """The folders into which it goes."""

    calls: str = ""
    """The lines that may call Make or Pixi."""

    runs: str | None = None
    """What stands for the code of a Python script when only commands are asked for."""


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
        return frozenset(
            path
            for path in self.view.committed.files
            if _SCRIPT.fullmatch(path)
            or (_NODE_SCRIPT.fullmatch(path) and path_exclusion(path) is None)
        )

    @cached_property
    def _packages(self) -> Mapping[str, NpmPackage]:
        """Return the packages of npm by their folder."""
        return npm_packages(self.view.committed)

    @cached_property
    def _top(self) -> frozenset[str]:
        """Return the names at the top of the repository."""
        return frozenset(path.partition("/")[0] for path in self.view.committed.files)

    @cached_property
    def _inside(self) -> frozenset[str]:
        """Return each path as it is written from every folder above the script."""
        parts = [path.split("/") for path in self._known]
        return frozenset("/".join(path[n:]) for path in parts for n in range(1, len(path)))

    def _path(self, word: str) -> str:
        """Return a path as it stands in the repository.

        What stands in front of it is the folder of the checkout, often a variable. A path
        that begins with a folder of the repository has nothing in front, and one into an
        environment or the system names no script of the repository.
        """
        while "/" in word and word.partition("/")[0] not in self._top | _ELSEWHERE:
            word = word.partition("/")[2]
        return word

    def _starting(self, text: str, started: Iterable[str], calls: str) -> _Commands:
        """Return a text with the scripts among the programs that it starts.

        A single word without an ending is a program of the system. Only with ``./`` in front
        it is a script.
        """
        paths = [word for word in started if "/" in word or _A_FILE.search(word)]
        return _Commands(
            text,
            self._known.intersection(map(self._path, paths)),
            self._inside.intersection(word.removeprefix("./") for word in paths),
            frozenset(posixpath.normpath(folder) for folder in _FOLDER.findall(text)),
            calls,
        )

    def _commands(self, text: str) -> _Commands:
        """Return a text of shell commands with what it starts, scripts of npm included."""
        text = "\n".join(filter(None, [text, npm_scripts_run_by(text, self._packages)]))
        calls = "\n".join(line for line in text.split("\n") if _MAY_CALL.search(line))
        return self._starting(text, programs(text), calls)

    def _script(self, path: str) -> _Commands:
        """Return the commands of a script; a file without an ending needs a ``#!`` line."""
        text = self.view.committed.show(path)
        if _NODE_SCRIPT.fullmatch(path):
            return self._commands(
                "\n".join([f"cd {self._package_of(path)}", *node_commands(text)])
            )
        if path.endswith(".py"):
            code = _LISTED_WORDS.sub(" ", _LONG_TEXTS.sub("", evidence_text(path, text)))
            nodes = script_nodes(text)
            lines = [(as_line(words), certain) for words, certain in script_commands(nodes)]
            calls = "\n".join(line for line, _ in lines)
            told = self._starting(code, script_programs(nodes), calls)
            imported = self._known.intersection(_imported_by(path, nodes))
            runs = [line for line, certain in lines if certain]
            runs += [f"python {module}" for module in sorted(imported)]
            return replace(told, named=told.named | imported, runs=enforced("\n".join(runs)))
        if not path.endswith((".bash", ".sh")) and not text.startswith("#!"):
            return _Commands("")
        return self._commands(enforced(evidence_text(path, text)))

    def _package_of(self, path: str) -> str:
        """Return the folder of the npm package that a file belongs to."""
        folder = posixpath.dirname(path)
        while folder and folder not in self._packages:
            folder = posixpath.dirname(folder)
        return folder or "."

    def started_by(self, one: _Commands, folders: frozenset[str]) -> frozenset[str]:
        """Return the scripts that a text starts for somebody who stands in the folders."""
        return one.named | self._known.intersection(
            f"{folder}/{word}" for folder in folders for word in one.words
        )


_WALKED: Final[WeakKeyDictionary[Tier0View, list[tuple[list[_Commands], frozenset[str]]]]] = (
    WeakKeyDictionary()
)
"""What the hosted jobs of each view run, for as long as somebody holds the view."""


def _all_it_starts(
    steps: list[_Commands], called: Callable[[str], list[str]], scripts: _Scripts
) -> tuple[list[_Commands], frozenset[str]]:
    """Return the steps of a job with what they start, and the scripts among it by their path.

    ``called`` gives the lines that a text runs through Pixi and Make. A script may start
    Make, a recipe may start a script, and a Python script may import another one, so they are
    looked for until nothing new is found. A script stands in the folders of whoever starts it.
    """
    begun: dict[str, frozenset[str]] = {}
    while True:
        calls = "\n".join(one.calls for one in (*steps, *map(scripts.read, begun)))
        first = [*steps, *map(scripts.commands, called(calls))]
        found: dict[str, frozenset[str]] = {}
        for one, folders in [
            *((one, one.folders) for one in first),
            *((scripts.read(path), folders) for path, folders in begun.items()),
        ]:
            for path in scripts.started_by(one, folders):
                found[path] = found.get(path, scripts.read(path).folders) | folders
        if found == begun:
            return [*first, *map(scripts.read, sorted(begun))], frozenset(begun)
        begun = found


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
