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

_FOLDER: Final = re.compile(r"\bcd[ \t]+[\"']?([\w./-]+)")
_WORD: Final = re.compile(r"[\w./-]+")
_MODULE: Final = re.compile(r"-m ([\w.]+)")
_ALWAYS: Final = frozenset({"true", "${{ true }}"})
_NEVER: Final = frozenset({"false", "${{ false }}"})


def hosted_jobs(view: Tier0View) -> tuple[str, ...]:
    """Return what each hosted job runs, one text for each job.

    Parameters
    ----------
    view : Tier0View
        The repository.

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
    scripts = _Scripts(tuple(path for path in view.committed.files if _SCRIPT.fullmatch(path)))
    read = cache(lambda path: scripts.script(path, view.committed.show(path)))
    return tuple(
        _with_all_it_starts(_enforced(job), makefile, scripts, read)
        for text in view.workflows.values()
        for job in _jobs(view, text)
    )


def _jobs(view: Tier0View, workflow: str) -> Iterator[str]:
    """Yield the text of the steps of each job that can end its workflow."""
    try:
        document = parse_workflow_yaml(workflow).mapping()
        for job in document["jobs"].mapping().values():
            fields = job.mapping()
            if _may_fail(fields) or "steps" not in fields:
                continue
            folder = _default_folder(fields) or _default_folder(document)
            yield "\n".join(_steps(view, fields["steps"], folder, frozenset()))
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
            yield f"cd {place}" if place else ""
            yield evidence_text("step.sh", fields["run"].scalar())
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
    """A text of commands, and what it says about the scripts of the repository."""

    text: str
    started: frozenset[str]
    """The scripts that it names by their path or as a module, or that it imports."""

    words: frozenset[str]
    """The words that name a script to somebody who stands in the right folder."""

    folders: frozenset[str]
    """The folders into which it goes."""

    makes: str
    """The lines that may call Make."""


@dataclass(frozen=True)
class _Scripts:
    """The scripts that a job of a repository can start.

    Many jobs start the same scripts, so what a text says about them is found once for each
    text and not again for each job.
    """

    paths: tuple[str, ...]

    @cached_property
    def _known(self) -> frozenset[str]:
        """Return the scripts without their order."""
        return frozenset(self.paths)

    @cached_property
    def _modules(self) -> dict[str, str]:
        """Return the scripts by their name as a module."""
        return {path.removesuffix(".py").replace("/", "."): path for path in self.paths}

    @cached_property
    def _inside(self) -> frozenset[str]:
        """Return each path as it is written from every folder above the script."""
        return frozenset(end for path in self.paths for end in _ends(path))

    def commands(self, text: str, imported: frozenset[str] = frozenset()) -> _Commands:
        """Return a text with what it says about the scripts."""
        words = frozenset(found[0].removeprefix("./") for found in _WORD.finditer(text))
        modules = (self._modules.get(found[1], "") for found in _MODULE.finditer(text))
        named = frozenset(end for word in words for end in (word, *_ends(word)))
        return _Commands(
            text,
            self._known & named.union(modules, imported),
            self._inside & words,
            frozenset(posixpath.normpath(folder) for folder in _FOLDER.findall(text)),
            "\n".join(line for line in text.split("\n") if "make" in line.lower()),
        )

    def script(self, path: str, text: str) -> _Commands:
        """Return the commands of a script; a file without an ending needs a ``#!`` line."""
        if path.endswith(".py"):
            code = _LISTED_WORDS.sub(" ", _LONG_TEXTS.sub("", evidence_text(path, text)))
            return self.commands(code, frozenset(_imported_by(path, text)))
        if not path.endswith((".bash", ".sh")) and not text.startswith("#!"):
            return self.commands("")
        return self.commands(_enforced(evidence_text(path, text)))


def _ends(path: str) -> Iterator[str]:
    """Yield what stands behind each slash of a path."""
    while "/" in path:
        path = path.partition("/")[2]
        yield path


def _with_all_it_starts(
    job: str, makefile: str, scripts: _Scripts, read: Callable[[str], _Commands]
) -> str:
    """Return the commands of a job with the recipes and the scripts that they start.

    A script may start Make, a recipe may start a script, and a Python script may import
    another one, so they are looked for until nothing new is found.
    """
    own = scripts.commands(job)
    begun: dict[str, _Commands] = {}
    while True:
        makes = "\n".join(one.makes for one in (own, *begun.values()))
        recipes = scripts.commands(_enforced(recipes_run_by(makes, makefile)))
        every = (own, recipes, *begun.values())
        words = frozenset().union(*(one.words for one in every))
        started = {
            *(path for one in every for path in one.started),
            *(f"{folder}/{word}" for one in every for folder in one.folders for word in words),
        }
        new = [path for path in scripts.paths if path in started and path not in begun]
        if not new:
            return "\n".join(one.text for one in every)
        begun.update((path, read(path)) for path in new)


def _imported_by(path: str, text: str) -> Iterator[str]:
    """Yield where a Python script can find its modules: beside itself, or from the top folder."""
    try:
        nodes = list(ast.walk(ast.parse(text)))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return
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
