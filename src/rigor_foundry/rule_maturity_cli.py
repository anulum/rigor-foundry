# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that rates the rules
"""``rigor maturity-evaluate`` derives the status of each rule from judged cases."""

from __future__ import annotations

import argparse
from pathlib import Path

from .cli_parsers import SubParsers
from .rule_maturity_manifest import evaluate_rule_maturity_manifest
from .safe_output import write_new_output


def _maturity_evaluate_command(args: argparse.Namespace) -> int:
    """Evaluate explicit adjudicated cases into per-rule maturity decisions."""
    report = evaluate_rule_maturity_manifest(args.cases)
    output = report.to_json()
    if args.output is None:
        print(output, end="")
    else:
        write_new_output(args.output, output)
    return 0


def add_maturity_command(subparsers: SubParsers) -> None:
    """Register the evaluation of adjudicated cases."""
    maturity = subparsers.add_parser(
        "maturity-evaluate",
        help="Derive probation or active rule status from adjudicated review cases.",
    )
    maturity.add_argument("--cases", type=Path, required=True)
    maturity.add_argument("--output", type=Path)
    maturity.set_defaults(handler=_maturity_evaluate_command)
