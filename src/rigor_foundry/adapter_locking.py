# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — locks from measured statements
"""Measure gate tools where they ran, and lock only what their statements say truly.

The runs name each tool's environment and command line. A tool writes its statement from
a run. The release host measures the same run again and compares: a missing statement or
any difference leaves no lock.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from .adapter_statement import AdapterStatement
from .audit_primitives import require_exact_fields, require_mapping, require_string
from .gate_commands import GATE_TOOLS, CommandRefused, GateTool
from .jcs import load_json_document
from .python_environment import read_python_environment

RUNS_SCHEMA_VERSION: Final = "rigor.standards.tool-runs.v1"


@dataclass(frozen=True)
class ToolRun:
    """One gate run on this host.

    Attributes
    ----------
    adapter_id : str
        The name by which controls ask for the tool.
    environment : Path
        The virtual environment the tool ran in.
    argv : tuple[str, ...]
        The command line exactly as it was run.
    """

    adapter_id: str
    environment: Path
    argv: tuple[str, ...]


def parse_tool_runs(data: bytes) -> tuple[ToolRun, ...]:
    """Return the runs of one document.

    Parameters
    ----------
    data : bytes
        The document exactly as read.

    Returns
    -------
    tuple[ToolRun, ...]
        The runs, each of another tool that RIGOR knows.

    Raises
    ------
    ValueError
        When the document is malformed, a tool is unknown or named twice, or an
        environment has no absolute path.
    """
    document = require_mapping(load_json_document(data, label="tool runs"), "tool runs")
    require_exact_fields(document, frozenset({"schema_version", "runs"}), "tool-runs")
    if document["schema_version"] != RUNS_SCHEMA_VERSION:
        raise ValueError(f"the runs' schema_version is not {RUNS_SCHEMA_VERSION}")
    if not isinstance(document["runs"], list) or not document["runs"]:
        raise ValueError("runs must be a list with at least one run")
    runs: dict[str, ToolRun] = {}
    for item in document["runs"]:
        row = require_mapping(item, "run")
        require_exact_fields(row, frozenset({"adapter_id", "environment", "argv"}), "run")
        adapter_id = require_string(row["adapter_id"], "run.adapter_id")
        environment = Path(require_string(row["environment"], "run.environment"))
        argv = row["argv"]
        if adapter_id not in GATE_TOOLS or adapter_id in runs:
            raise ValueError(f"{adapter_id} is unknown or has two runs")
        if not environment.is_absolute():
            raise ValueError("run.environment must be an absolute path")
        if not isinstance(argv, list) or not all(isinstance(word, str) for word in argv):
            raise ValueError("run.argv must be a list of texts")
        runs[adapter_id] = ToolRun(adapter_id, environment, tuple(argv))
    return tuple(runs[name] for name in sorted(runs))


def measure_run(run: ToolRun, *, revision: str, made_at: str) -> AdapterStatement:
    """Return the statement that a run gives when it is measured now.

    Parameters
    ----------
    run : ToolRun
        The run; its rule files, environment and programs are read.
    revision : str
        The commit the tool's distribution was built from.
    made_at : str
        The UTC instant of the statement.

    Returns
    -------
    AdapterStatement
        The four members, read from this host.

    Raises
    ------
    CommandRefused
        When the command line names a start script of another environment.
    """
    tool: GateTool = GATE_TOOLS[run.adapter_id]
    call = tool.read(run.argv)
    script = Path(run.argv[0])
    if script.name != str(script) and script.parent.resolve() != (
        run.environment.resolve() / "bin"
    ):
        raise CommandRefused("the command starts a script of another environment")
    environment = read_python_environment(run.environment)
    executable = environment.distribution(tool.distribution)
    programs = {
        name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in tool.programs(call).items()
    }
    return AdapterStatement(
        adapter_id=run.adapter_id,
        version=str(executable["version"]),
        domains=tool.domains,
        members={
            "executable": executable,
            "config": {"files": [{"role": role, "sha256": digest} for role, digest in call.rules]},
            "command": {"argv": list(call.argv)},
            "environment": environment.member(programs),
        },
        made_by={
            "tool": tool.distribution,
            "version": str(executable["version"]),
            "revision": revision,
            "made_at": made_at,
        },
    )


def statement_differences(
    runs: tuple[ToolRun, ...], statements: tuple[AdapterStatement, ...]
) -> list[str]:
    """Return every point in which the statements are not what the runs give.

    Parameters
    ----------
    runs : tuple[ToolRun, ...]
        The runs of this host.
    statements : tuple[AdapterStatement, ...]
        The statements the tools wrote about them.

    Returns
    -------
    list[str]
        One text for each difference; empty when the statements hold.
    """
    names = [item.adapter_id for item in statements]
    found = [
        f"{name} has two statements" for name in sorted({n for n in names if names.count(n) > 1})
    ]
    found += [
        f"{name} has a statement but no run"
        for name in sorted(set(names) - {r.adapter_id for r in runs})
    ]
    by_name = {item.adapter_id: item for item in statements}
    for run in runs:
        stated = by_name.get(run.adapter_id)
        if stated is None:
            found.append(f"{run.adapter_id} has no statement")
            continue
        made = stated.made_by
        measured = measure_run(run, revision=made["revision"], made_at=made["made_at"])
        found += [
            f"{run.adapter_id}: {path} is {_short(said)} in the statement, "
            f"{_short(real)} on this host"
            for path, said, real in _compare(stated.to_dict(), measured.to_dict(), "")
        ]
    return found


def _compare(said: object, real: object, path: str) -> list[tuple[str, object, object]]:
    """Return where two documents differ; records of a list are matched by their name."""
    if isinstance(said, list) and isinstance(real, list):
        said, real = _keyed(said), _keyed(real)
    if isinstance(said, dict) and isinstance(real, dict):
        return [
            row
            for key in sorted(set(said) | set(real))
            for row in _compare(
                said.get(key), real.get(key), f"{path}.{key}" if path else str(key)
            )
        ]
    return [] if said == real else [(path, said, real)]


def _keyed(rows: list[object]) -> dict[str, object]:
    """Return a list's items by the path or name that each has, by option, or by place."""
    keyed: dict[str, object] = {}
    option = ""
    for place, item in enumerate(rows):
        named = item if isinstance(item, dict) else {}
        label = named.get("path") or named.get("name") or place
        if isinstance(item, str) and item.startswith("--"):
            option = label = item
        elif option:
            label = f"{option} {item}"
        keyed[f"[{label}]"] = item
    return keyed


def _short(value: object) -> str:
    """Return a value for a message; one that is not there is named so."""
    if isinstance(value, dict):
        value = value.get("sha256")
    return "absent" if value is None else str(value)[:80]
