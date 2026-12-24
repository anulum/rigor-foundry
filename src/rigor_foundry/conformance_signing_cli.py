# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — conformance signing CLI
"""Sign the conformance statement of a staged release with the operator's gate keys."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Final

from .conformance import OUTPUTS
from .conformance_signing import sign_conformance
from .cra_protocol import json_text
from .cra_sbom import read_import_file
from .operator_keys import load_ed25519_private_key, load_ml_dsa_65_private_key
from .plan_admission import GateKey
from .safe_output import write_new_output

MAX_STAGED_BYTES: Final = 4 * 1024 * 1024


def _conformance_sign_command(args: argparse.Namespace) -> int:
    """Read the six staged files, sign their statement and create the envelope file."""
    staged = {
        name: read_import_file(
            args.staged / name, maximum_bytes=MAX_STAGED_BYTES, label=f"staged file {name}"
        )[0]
        for name in OUTPUTS
    }
    key = GateKey(
        ed25519=load_ed25519_private_key(args.ed25519_key, label="gate Ed25519 key"),
        ml_dsa_65=load_ml_dsa_65_private_key(args.ml_dsa_65_key, label="gate ML-DSA-65 key"),
        epoch=args.key_epoch,
    )
    signed = sign_conformance(staged, key, repository=args.repository, revision=args.revision)
    write_new_output(args.out, signed.envelope.decode("utf-8"))
    print(
        json_text(
            {
                "envelope": str(args.out),
                "envelope_sha256": signed.envelope_sha256,
                "key_bundle": signed.key_bundle,
                "repository": args.repository,
                "revision": args.revision,
                "signer_key_id": signed.signer_key_id,
                "statement_sha256": signed.statement_sha256,
            }
        ),
        end="",
    )
    return 0


def add_conformance_sign_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the signer of conformance statements."""
    parser = subparsers.add_parser(
        "conformance-sign",
        help=(
            "Sign the conformance statement of a staged release with the operator's "
            "rigor_gate Ed25519 and ML-DSA-65 keys; the release host decides whether it "
            "trusts them."
        ),
    )
    parser.add_argument("--staged", type=Path, required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--ed25519-key", type=Path, required=True)
    parser.add_argument("--ml-dsa-65-key", type=Path, required=True)
    parser.add_argument("--key-epoch", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.set_defaults(handler=_conformance_sign_command)
