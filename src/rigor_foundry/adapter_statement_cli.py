# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — adapter statement and adapter locks CLI
"""Write a gate tool's statement, and the adapter locks of statements that hold."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from .adapter_locking import (
    measure_run,
    parse_tool_runs,
    statement_differences,
)
from .adapter_statement import parse_adapter_statement, statement_bytes
from .cra_protocol import json_text
from .cra_sbom import read_import_file
from .gate_commands import GATE_TOOLS
from .safe_output import write_new_output
from .standards_assessment import render_adapter_locks

MAX_INPUT_BYTES: Final = 64 * 1024 * 1024


def _read(path: Path, label: str) -> bytes:
    """Return one input file's exact bytes."""
    return read_import_file(path, maximum_bytes=MAX_INPUT_BYTES, label=label)[0]


def _statement_command(args: argparse.Namespace) -> int:
    """Measure the run of one tool and create its statement."""
    runs = {run.adapter_id: run for run in parse_tool_runs(_read(args.runs, "tool runs"))}
    if args.adapter not in runs:
        raise ValueError(f"the runs hold none of {args.adapter}")
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    measured = measure_run(runs[args.adapter], revision=args.revision, made_at=now)
    data = statement_bytes(measured)
    parse_adapter_statement(data)
    write_new_output(args.out, data.decode("utf-8"))
    print(json_text({"statement": str(args.out), **measured.lock().to_dict()}), end="")
    return 0


def _locks_command(args: argparse.Namespace) -> int:
    """Measure every run again and create the locks, or print what differs."""
    runs = parse_tool_runs(_read(args.runs, "tool runs"))
    statements = tuple(
        parse_adapter_statement(_read(path, "adapter statement")) for path in args.statement
    )
    differences = statement_differences(runs, statements)
    if differences:
        print(json_text({"locks": None, "differences": differences}), end="")
        return 1
    locks = tuple(item.lock() for item in statements)
    write_new_output(args.out, render_adapter_locks(locks))
    adapters = {lock.adapter_id: lock.adapter_digest for lock in locks}
    print(json_text({"locks": str(args.out), "adapters": adapters}), end="")
    return 0


def add_adapter_commands(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the commands that state and lock the gate tools."""
    statement = subparsers.add_parser(
        "adapter-statement",
        help="State the files, rules, command and environment of one gate tool's run.",
    )
    statement.add_argument("--runs", type=Path, required=True)
    statement.add_argument("--adapter", choices=sorted(GATE_TOOLS), default="rigor-gate")
    statement.add_argument(
        "--revision",
        required=True,
        help="The 40-digit commit the tool's distribution was built from.",
    )
    statement.add_argument("--out", type=Path, required=True)
    statement.set_defaults(handler=_statement_command)
    locks = subparsers.add_parser(
        "adapter-locks",
        help="Measure the gate tools' runs again and lock the statements that hold.",
    )
    locks.add_argument("--runs", type=Path, required=True)
    locks.add_argument("--statement", type=Path, action="append", required=True)
    locks.add_argument("--out", type=Path, required=True)
    locks.set_defaults(handler=_locks_command)
