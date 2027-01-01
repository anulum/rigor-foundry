# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — reusable repository-audit CLI
"""Command-line workflow for scanning, reviewing, and promoting findings."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Collection, Sequence
from typing import TYPE_CHECKING, NoReturn

from .cli_commands import COMMAND_GROUPS, COMMANDS
from .render_output import display_text
from .version import __version__

if TYPE_CHECKING:
    from .models import AuditReport


class _DisplayArgumentParser(argparse.ArgumentParser):
    """Keep invalid command arguments printable in argument parser diagnostics."""

    def error(self, message: str) -> NoReturn:
        """Print an encoded usage error and exit with the standard status."""
        super().error(display_text(message))


def report_markdown(report: AuditReport) -> str:
    """Render a report summary that labels every result as a candidate.

    The stable contract binds this name to this module, so it stays here and reads the module
    that does the work when it is called.

    Parameters
    ----------
    report : AuditReport
        Integrity-verified audit report.

    Returns
    -------
    str
        Markdown summary with category/rule counts and verification caveat.
    """
    from .audit_markdown import markdown_summary

    return markdown_summary(report)


def _needed(arguments: Sequence[str]) -> Collection[str]:
    """Return the commands that the parser must know in full to read these arguments.

    One that begins with its command needs this one. The general help, the version and a wrong
    command need only the names. Before any other first argument, such as ``--`` or a shortened
    option, the parser itself finds the command, so every one must be complete.
    """
    first = arguments[0] if arguments else ""
    if first in COMMANDS:
        return (first,)
    if first in {"-h", "--help", "--version"} or not first.startswith("-"):
        return ()
    return COMMANDS


def _parser(complete: Collection[str] = COMMANDS) -> argparse.ArgumentParser:
    """Build the command-line parser, with the arguments of the named commands only."""
    return _with_commands(_DisplayArgumentParser(description=__doc__), complete)


def _with_commands(
    parser: argparse.ArgumentParser, complete: Collection[str]
) -> argparse.ArgumentParser:
    """Add the version and every command to the parser.

    A command that is not named has its name and its line of help, and its module stays unread.
    """
    parser.add_argument("--version", action="version", version=f"rigor {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for group in COMMAND_GROUPS:
        if group.summaries.keys().isdisjoint(complete):
            for name, summary in group.summaries.items():
                subparsers.add_parser(name, help=summary)
        else:
            group.add(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the repository-audit command-line workflow.

    Parameters
    ----------
    argv : Sequence[str] | None, default=None
        Optional arguments excluding the executable name.

    Returns
    -------
    int
        Zero for a successful command, one for a candidate/review gate failure,
        and two for invalid input or unsafe repository state.

    """
    arguments = sys.argv[1:] if argv is None else list(argv)
    args = _parser(_needed(arguments)).parse_args(arguments)
    try:
        return int(args.handler(args))
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
        print(f"repository audit error: {display_text(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
