# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — command that judges one attempt of an operation
"""Judge one attempt from the hub's evidence bundle and sign the statement."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from .attempt_judge import NoJudgementError, judge_attempt
from .attempt_statement import (
    ADMITTED,
    MAX_ENVELOPE_BYTES,
    correct_judgement,
    emit_attempt_statement,
)
from .cli_parsers import SubParsers
from .cra_protocol import json_text
from .cra_sbom import read_import_file
from .hub_evidence_bundle import (
    MAX_BUNDLE_BYTES,
    MAX_TRUST_BYTES,
    read_evidence_bundle,
    read_hub_trust,
)
from .operator_keys import load_ed25519_private_key, load_ml_dsa_65_private_key
from .plan_admission import GateKey
from .safe_output import write_new_output
from .version import __version__

NO_JUDGEMENT: Final = 3
"""Exit code when the verified evidence does not hold what a judgement needs."""


def _read(path: Path, label: str, maximum_bytes: int) -> bytes:
    """Return the bytes of one bounded regular file."""
    return read_import_file(path, maximum_bytes=maximum_bytes, label=label)[0]


def _attempt_judge_command(args: argparse.Namespace) -> int:
    """Judge first, then open the keys, so that no key is read for nothing."""
    keys = read_hub_trust(_read(args.hub_trust, "hub trust file", MAX_TRUST_BYTES))
    bundle = read_evidence_bundle(_read(args.bundle, "evidence bundle", MAX_BUNDLE_BYTES), keys)
    try:
        judgement = judge_attempt(
            bundle,
            operation_id=args.operation_id,
            attempt_id=args.attempt_id,
            issued_at_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            rigor_foundry_version=__version__,
        )
    except NoJudgementError as reason:
        print(f"no judgement: {reason}", file=sys.stderr)
        return NO_JUDGEMENT
    if args.corrects is not None:
        earlier = _read(args.corrects, "earlier statement", MAX_ENVELOPE_BYTES)
        judgement = correct_judgement(judgement, earlier)
    key = GateKey(
        ed25519=load_ed25519_private_key(args.ed25519_key, label="gate Ed25519 key"),
        ml_dsa_65=load_ml_dsa_65_private_key(args.ml_dsa_65_key, label="gate ML-DSA-65 key"),
        epoch=args.key_epoch,
    )
    signed = emit_attempt_statement(judgement, key)
    write_new_output(args.out, signed.envelope.decode("utf-8"))
    print(
        json_text(
            {
                "attempt_id": judgement.attempt_id,
                "attester_key_id": signed.attester_key_id,
                "envelope": str(args.out),
                "evidence_bundle_sha256": judgement.evidence_bundle_sha256,
                "hub_key_id": bundle.key_id,
                "intent_sha256": judgement.intent_sha256,
                "key_bundle": signed.key_bundle,
                "observation_seq": judgement.observation_seq,
                "operation_id": judgement.operation_id,
                "parent_generation": judgement.parent_generation,
                "reason": judgement.reason,
                "statement_sha256": signed.envelope_sha256,
                "verdict": judgement.verdict,
            }
        ),
        end="",
    )
    return 0 if judgement.verdict == ADMITTED else 1


def add_attempt_judge_command(subparsers: SubParsers) -> None:
    """Register the judge of attempts."""
    parser = subparsers.add_parser(
        "attempt-judge",
        help=(
            "Judge one attempt of an operation from the hub's signed evidence bundle and "
            "sign the statement with the operator's rigor_gate Ed25519 and ML-DSA-65 keys."
        ),
    )
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--hub-trust", type=Path, required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--attempt-id", required=True)
    parser.add_argument("--corrects", type=Path)
    parser.add_argument("--ed25519-key", type=Path, required=True)
    parser.add_argument("--ml-dsa-65-key", type=Path, required=True)
    parser.add_argument("--key-epoch", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.set_defaults(handler=_attempt_judge_command)
