# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — SECURITY-INSIGHTS.yml schema check
"""Validate SECURITY-INSIGHTS.yml against the pinned Security Insights v2.2.0 CUE schema.

The schema is ``spec/schema.cue`` of ossf/security-insights-spec at commit
701ac2a0 (tag v2.2.0), fetched by exact URL and held to its SHA-256. The check runs
the pinned CUE executable with ``-d '#SecurityInsights'``: the schema file holds only
definitions, so vetting without naming the root definition would accept almost any
document.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess  # nosec B404
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools.command_limit import COMMAND_SECONDS

SCHEMA_URL: Final = (
    "https://raw.githubusercontent.com/ossf/security-insights-spec/"
    "701ac2a02ef17fc8b316f5df685428773c51372a/spec/schema.cue"
)
SCHEMA_SHA256: Final = "4e4b61470b5484fc8969f2a8a77ffbe0712a7c8a870c2079188f246c14cd58b1"
SCHEMA_ENV: Final = "RIGOR_SECURITY_INSIGHTS_SCHEMA_PATH"
ROOT_DEFINITION: Final = "#SecurityInsights"
DOCUMENT: Final = "SECURITY-INSIGHTS.yml"


class SecurityInsightsError(ValueError):
    """The schema is not the pinned one, or the document does not satisfy it."""


def vet_command(cue: Path, schema: Path, document: Path) -> list[str]:
    """Return the exact ``cue vet`` argument vector the check runs.

    Parameters
    ----------
    cue : Path
        The pinned CUE executable.
    schema : Path
        The pinned schema file.
    document : Path
        The Security Insights document.

    Returns
    -------
    list[str]
        The argument vector, naming the root definition.
    """
    return [str(cue), "vet", "-d", ROOT_DEFINITION, str(schema), str(document)]


def check(cue: Path, schema: Path, document: Path) -> None:
    """Refuse an unpinned schema or a document the pinned schema rejects.

    Parameters
    ----------
    cue : Path
        The pinned CUE executable.
    schema : Path
        The schema file, which must have the pinned digest.
    document : Path
        The Security Insights document.

    Raises
    ------
    SecurityInsightsError
        When the schema digest differs from the pin or ``cue vet`` fails.
    """
    digest = hashlib.sha256(schema.read_bytes()).hexdigest()
    if digest != SCHEMA_SHA256:
        raise SecurityInsightsError(f"Security Insights schema {digest} differs from the pin")
    completed = subprocess.run(  # nosec B603
        vet_command(cue, schema, document),
        capture_output=True,
        text=True,
        check=False,
        shell=False,
        timeout=COMMAND_SECONDS,
    )
    if completed.returncode != 0:
        raise SecurityInsightsError(
            f"{document.name} does not satisfy {ROOT_DEFINITION}: "
            f"{(completed.stderr or completed.stdout).strip()}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Print a schema pin field, or check the repository document.

    Parameters
    ----------
    argv : Sequence[str] | None
        ``url``, ``sha256`` or ``check [--cue PATH] [--schema PATH] [--document PATH]``;
        None reads the process arguments.

    Returns
    -------
    int
        0 when the field was printed or the document passed, 1 when it failed.
    """
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("url")
    commands.add_parser("sha256")
    run = commands.add_parser("check")
    run.add_argument("--cue", type=Path, default=Path(sys.prefix) / "bin" / "cue")
    run.add_argument("--schema", type=Path, default=None)
    run.add_argument("--document", type=Path, default=Path(DOCUMENT))
    arguments = parser.parse_args(argv)
    if arguments.command == "url":
        print(SCHEMA_URL)
        return 0
    if arguments.command == "sha256":
        print(SCHEMA_SHA256)
        return 0
    schema = arguments.schema or Path(os.environ.get(SCHEMA_ENV, ""))
    try:
        check(arguments.cue, schema, arguments.document)
    except (OSError, SecurityInsightsError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"{arguments.document} satisfies {ROOT_DEFINITION} of Security Insights 2.2.0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
