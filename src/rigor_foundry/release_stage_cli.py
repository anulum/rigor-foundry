# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the command that stages release documents
"""Give the release documents of ``addendum_g`` a command of ``rigor``.

The package imports the generator before a module call can run it, so Python warns about
``python -m rigor_foundry.addendum_g``. This command has no such warning.
"""

from __future__ import annotations

import argparse

from .addendum_g import add_stage_arguments, stage_files


def _release_stage_command(args: argparse.Namespace) -> int:
    """Stage the six files of a release."""
    return stage_files(args.root, args.input, args.output)


def add_release_stage_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the command that stages the release documents."""
    parser = subparsers.add_parser(
        "release-stage",
        help="Stage the six release documents of one commit for review and signing.",
    )
    add_stage_arguments(parser)
    parser.set_defaults(handler=_release_stage_command)
