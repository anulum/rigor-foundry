# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the command that derives the claims of a release
"""Give the export of a release a command of ``rigor``.

``rigor release-export`` reads the files that it is given and writes one new file.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Final

from .cli_parsers import SubParsers
from .conformance import encode
from .cra_sbom import read_import_file
from .release_export import ReleaseFiles, export_release, read_release_commit
from .render_output import display_text
from .safe_output import write_new_output

_FILE_LIMIT: Final = 64 * 1024 * 1024


def _read(path: Path) -> bytes:
    """Return the bytes of one supplied file, which may not be a link."""
    return read_import_file(path, maximum_bytes=_FILE_LIMIT, label=path.name)[0]


def _release_export_command(args: argparse.Namespace) -> int:
    """Write the generator's input to a new file and print the reason for every status."""
    try:
        claimed = args.standards_profile
        files = ReleaseFiles(
            audit=_read(args.audit),
            lock=_read(args.lock),
            jobs=_read(args.jobs),
            snapshot=_read(args.snapshot),
            profile=_read(args.profile),
            registry=_read(args.registry),
            receipts=tuple(_read(path) for path in args.receipt),
            definitions=tuple(_read(path) for path in args.definition),
            service_key=_read(args.service_key),
            repositories=_read(args.repositories),
            standards_profile=None if claimed is None else _read(claimed),
        )
        tree = read_release_commit(args.root, files)
        export = export_release(tree, files, claims_path=args.claims)
        write_new_output(args.output, encode(export.document).decode() + "\n")
    except (ValueError, KeyError, TypeError, OSError, RuntimeError) as error:
        print(f"release export refused: {display_text(str(error))}", file=sys.stderr)
        return 2
    print(export.notice)
    print(
        f"Other repositories whose history was not checked here: {export.unchecked_repositories}"
    )
    print(
        f"Commits without a receipt from all roots through the audited commit: {len(export.uncovered_commits)}"
    )
    for commit in export.uncovered_commits:
        print(commit)
    for claim in export.claims:
        print(f"{claim.row['control']}: {claim.row['status']} ({claim.reason})")
    return 0


def add_release_export_command(subparsers: SubParsers) -> None:
    """Register the command that derives the claims of a release."""
    parser = subparsers.add_parser(
        "release-export",
        help="Rehearse release claims and check completion receipts against one commit.",
    )
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--claims", required=True, metavar="COMMITTED_PATH")
    for name in ("audit", "lock", "jobs", "snapshot", "profile", "registry", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--standards-profile", type=Path)
    parser.add_argument("--receipt", required=True, type=Path, action="append")
    parser.add_argument("--definition", required=True, type=Path, action="append")
    parser.add_argument("--service-key", required=True, type=Path)
    parser.add_argument("--repositories", required=True, type=Path)
    parser.set_defaults(handler=_release_export_command)
