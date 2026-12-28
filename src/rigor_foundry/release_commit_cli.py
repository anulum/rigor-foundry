# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the command that checks the commit of a release
"""Give the check of the commit that a release tags a command of ``rigor``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .cli_parsers import SubParsers
from .release_commit import check_release_commit
from .render_output import display_text


def _release_commit_command(args: argparse.Namespace) -> int:
    """Say which audited commit a release rests on, or why it rests on none."""
    try:
        release = check_release_commit(args.root, revision=args.revision, tag=args.tag)
    except (ValueError, OSError, RuntimeError) as error:
        print(f"release commit refused: {display_text(str(error))}", file=sys.stderr)
        return 2
    print(f"commit {release.commit} of {release.repository} {release.version}")
    print(f"differs from the audited commit {release.audited}")
    print(f"only by {', '.join(release.documents)}")
    return 0


def add_release_commit_command(subparsers: SubParsers) -> None:
    """Register the check of the commit that a release tags."""
    parser = subparsers.add_parser(
        "release-commit",
        help="Check that a release commit adds only its documents to the audited commit.",
    )
    parser.add_argument("--root", required=True, type=Path)
    named = parser.add_mutually_exclusive_group()
    named.add_argument("--revision", help="full commit id, HEAD when absent")
    named.add_argument("--tag", help="release tag that names the commit")
    parser.set_defaults(handler=_release_commit_command)
