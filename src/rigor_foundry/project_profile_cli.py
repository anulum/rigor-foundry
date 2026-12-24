# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — project profile sealing CLI
"""Write the sealed form of a project profile that was written by hand."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Final

from .cra_protocol import json_text
from .cra_sbom import read_import_file
from .jcs import load_json_document
from .project_profile_sealing import seal_project_profile
from .safe_output import write_new_output

MAX_DRAFT_BYTES: Final = 4 * 1024 * 1024


def _project_profile_seal_command(args: argparse.Namespace) -> int:
    """Read a draft, compute its digests and create the profile file."""
    draft = read_import_file(
        args.draft, maximum_bytes=MAX_DRAFT_BYTES, label="project profile draft"
    )[0]
    profile = seal_project_profile(load_json_document(draft, label="project profile draft"))
    write_new_output(args.out, json_text(profile.to_dict()))
    print(
        json_text(
            {
                "profile": str(args.out),
                "profile_id": profile.profile_id,
                "profile_digest": profile.profile_digest,
            }
        ),
        end="",
    )
    return 0


def add_project_profile_seal_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the command that seals a project profile."""
    parser = subparsers.add_parser(
        "project-profile-seal",
        help="Compute the digests of a project profile that was written without them.",
    )
    parser.add_argument("--draft", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.set_defaults(handler=_project_profile_seal_command)
