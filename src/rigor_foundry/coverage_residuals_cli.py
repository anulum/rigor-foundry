# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command on coverage residuals
"""``rigor residuals-check`` holds the coverage residuals against their evidence."""

from __future__ import annotations

import argparse
from pathlib import Path

from .cli_parsers import SubParsers
from .coverage_residuals import DEFAULT_COVERAGE_RESIDUAL_MANIFEST, coverage_residual_errors


def _residuals_check_command(args: argparse.Namespace) -> int:
    """Validate classified residual evidence and preregistered negative searches."""
    try:
        failed = bool(coverage_residual_errors(args.root, args.manifest))
    except Exception:
        failed = True
    print("coverage residuals: FAIL" if failed else "coverage residuals: PASS")
    return int(failed)


def add_residuals_command(subparsers: SubParsers) -> None:
    """Register the check of the residual manifest."""
    residuals = subparsers.add_parser(
        "residuals-check",
        help="Validate expiring classified coverage residuals.",
    )
    residuals.add_argument("--root", type=Path, required=True)
    residuals.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_COVERAGE_RESIDUAL_MANIFEST,
    )
    residuals.set_defaults(handler=_residuals_check_command)
