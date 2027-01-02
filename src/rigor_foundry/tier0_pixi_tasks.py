# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what a job runs through the tasks of Pixi
"""Return the commands of the Pixi tasks that a job starts.

``pixi run NAME`` starts the task of that name with the tasks that it depends on. A name that
is no task is an ordinary command, which stands in the job itself. Only the manifest at the top
of the repository is read, so a call with ``--manifest-path`` starts nothing here.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping

from .tier0_make_recipes import enforced
from .tier0_started_programs import as_line, programs
from .toml_documents import parse_toml


def pixi_manifest(pixi: str, project: str) -> Mapping[str, object]:
    """Return the manifest of a repository's Pixi workspace.

    Parameters
    ----------
    pixi : str
        The text of ``pixi.toml``, empty when there is none.
    project : str
        The text of ``pyproject.toml``, where the same tables can stand below ``tool.pixi``.

    Returns
    -------
    Mapping[str, object]
        The tables of the manifest; none when the file is not well-formed.
    """
    try:
        return parse_toml(pixi) if pixi else _table(parse_toml(project), "tool", "pixi")
    except ValueError:
        return {}


def tasks_run_by(commands: str, manifest: Mapping[str, object]) -> str:
    """Return the commands that a text runs through the tasks of Pixi.

    Parameters
    ----------
    commands : str
        A text of shell commands without its remarks.
    manifest : Mapping[str, object]
        The tables of the Pixi manifest.

    Returns
    -------
    str
        One task on each line, in the folder that it names; empty when none is started.
        Each task is given once.
    """
    tasks: dict[str, list[object]] = {}
    for name, task in _tasks(manifest):
        tasks.setdefault(name, []).append(task)
    calls = [line for line in enforced(commands).split("\n") if "pixi" in line.lower()]
    waiting = [name for line in calls if "--manifest-path" not in line for name in programs(line)]
    lines: list[str] = []
    for name in waiting:
        for task in tasks.pop(name, []):
            fields = task if isinstance(task, Mapping) else {"cmd": task}
            command = fields.get("cmd", "")
            if isinstance(task, list):
                waiting += _names(task)
                continue
            waiting += _names(fields.get("depends-on"))
            line = as_line([*map(str, command)]) if isinstance(command, list) else str(command)
            goes = f"cd {fields['cwd']} && " if "cwd" in fields else ""
            lines += [f"{goes}{' ; '.join(enforced(line).splitlines())}"] if command else []
    return "\n".join(lines)


def _table(tables: Mapping[str, object], *names: str) -> Mapping[str, object]:
    """Return a table inside others, empty when it is not there."""
    found: object = tables
    for name in names:
        found = found.get(name) if isinstance(found, Mapping) else None
    return found if isinstance(found, Mapping) else {}


def _tasks(tables: Mapping[str, object]) -> Iterator[tuple[str, object]]:
    """Yield the tasks of a manifest with those of its features and platforms."""
    pending = [tables]
    while pending:
        inner = pending.pop()
        yield from _table(inner, "tasks").items()
        parts = [
            _table(inner, kind, x) for kind in ("feature", "target") for x in _table(inner, kind)
        ]
        pending.extend(reversed(parts))


def _names(wanted: object) -> list[str]:
    """Return the tasks that another one names: one word, or a list of words and tables."""
    entries = wanted if isinstance(wanted, list) else [wanted]
    named = (entry.get("task") if isinstance(entry, Mapping) else entry for entry in entries)
    return [name for name in named if isinstance(name, str)]
