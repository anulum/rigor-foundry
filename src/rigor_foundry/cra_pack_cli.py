# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — CRA pack signing CLI
"""Emit a signed fixed CRA StandardPack without retaining private key material."""

from __future__ import annotations

import argparse
from pathlib import Path

from .cra_pack import build_cra_pack, cra_pack_payload_digest
from .cra_protocol import json_text
from .internal_storage import write_new_text
from .operator_keys import load_ed25519_private_key
from .render_output import display_text
from .standard_pack import PackSignature
from .trust import STANDARD_PACK_SIGNATURE_DOMAIN, ed25519_signature_message


def _cra_pack_command(args: argparse.Namespace) -> int:
    """Sign and create one immutable CRA pack JSON file."""
    key = load_ed25519_private_key(args.signing_key, label="CRA pack signing key")
    payload_digest = cra_pack_payload_digest()
    signature = PackSignature.build(
        key_id=args.key_id,
        payload_digest=payload_digest,
        signature_hex=key.sign(
            ed25519_signature_message(
                signature_domain=STANDARD_PACK_SIGNATURE_DOMAIN,
                payload_digest=payload_digest,
            )
        ).hex(),
    )
    pack = build_cra_pack(signature)
    write_new_text(args.out, json_text(pack.to_dict()))
    print(
        f"created signed CRA StandardPack {pack.pack_digest} at {display_text(str(args.out))}; "
        "mapping evidence is not a compliance certification"
    )
    return 0


def add_cra_pack_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the externally keyed CRA StandardPack emitter."""
    parser = subparsers.add_parser(
        "cra-pack",
        help="Emit the fixed CRA StandardPack signed by an operator-supplied Ed25519 key.",
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)
    parser.add_argument("--key-id", required=True)
    parser.set_defaults(handler=_cra_pack_command)
