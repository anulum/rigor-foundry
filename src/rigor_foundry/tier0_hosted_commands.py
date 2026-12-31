# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what each hosted job of a repository runs
"""Return for each hosted job the commands whose failure ends it.

A job runs its steps, the local actions that they use, the Make targets that they call and
the scripts of the repository that any of these name. A step that may fail, a job that may
fail and a command whose failure is thrown away with ``|| true`` prove nothing, so they are
left out. Nothing is executed: a command behind a condition of the shell counts like any other.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Mapping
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
    jobs = [_enforced(job) for text in view.workflows.values() for job in _jobs(view, text)]
    return tuple(
        _with_scripts(view, f"{job}\n{_enforced(recipes_run_by(job, makefile))}") for job in jobs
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


def _with_scripts(view: Tier0View, text: str) -> str:
    """Return commands with the scripts that they name, and those that such scripts name."""
    left = [path for path in view.committed.files if _SCRIPT.fullmatch(path)]
    while named := [path for path in left if _is_named(path, text)]:
        left = [path for path in left if path not in named]
        text = "\n".join([text, *(_script(path, view.committed.show(path)) for path in named)])
    return text


def _is_named(path: str, text: str) -> bool:
    """Return whether commands start a script: by its path, as a module, or from a folder."""
    module = path.removesuffix(".py").replace("/", ".")
    if re.search(rf"(?<![\w.-]){re.escape(path)}(?![\w.-])|-m {re.escape(module)}(?![\w.])", text):
        return True
    folders = {posixpath.normpath(folder) for folder in _FOLDER.findall(text)}
    return any(
        re.search(rf"(?<![\w./-])(?:\./)?{re.escape(path[len(folder) + 1 :])}(?![\w./-])", text)
        for folder in folders
        if path.startswith(f"{folder}/")
    )


def _script(path: str, text: str) -> str:
    """Return the commands of a script; a file without an ending needs a ``#!`` line."""
    if path.endswith(".py"):
        return _LISTED_WORDS.sub(" ", _LONG_TEXTS.sub("", evidence_text(path, text)))
    if not path.endswith((".bash", ".sh")) and not text.startswith("#!"):
        return ""
    return _enforced(evidence_text(path, text))
