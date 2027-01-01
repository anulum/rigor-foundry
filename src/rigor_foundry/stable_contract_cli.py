# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that prints the contract
"""``rigor contract`` prints the compatibility contract with its digest."""

from __future__ import annotations

import argparse
import json

from .cli_parsers import SubParsers
from .stable_contract import stable_contract_manifest


def _contract_command(args: argparse.Namespace) -> int:
    """Print the digest-bound 1.0 compatibility contract."""
    del args
    print(json.dumps(stable_contract_manifest(), allow_nan=False, indent=2, sort_keys=True))
    return 0


def add_contract_command(subparsers: SubParsers) -> None:
    """Register the command that prints the contract."""
    contract = subparsers.add_parser(
        "contract",
        help="Print the digest-bound 1.0 Python, CLI, and schema compatibility contract.",
    )
    contract.set_defaults(handler=_contract_command)
