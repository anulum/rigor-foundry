# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — plan admission CLI
"""Emit one plan admission attestation signed by the operator's gate keys."""

from __future__ import annotations

import argparse
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from .cli_parsers import SubParsers
from .cra_protocol import json_text
from .cra_sbom import read_import_file
from .jcs import jcs_sha256, load_json_document
from .operator_keys import load_ed25519_private_key, load_ml_dsa_65_private_key
from .plan_admission import AdmissionClaim, GateKey, emit_plan_admission
from .safe_output import write_new_output
from .version import __version__

MAX_DOCUMENT_BYTES: Final = 4 * 1024 * 1024
MAX_VALID_MINUTES: Final = 1440
_UTC_SECOND: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _document(path: Path, label: str) -> object:
    """Read one bounded strict JSON document."""
    payload, _digest = read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label=label)
    return load_json_document(payload, label=label)


def _pack(text: str) -> tuple[str, str]:
    """Split one ``PACK_ID=SHA256`` argument."""
    pack, separator, digest = text.partition("=")
    if not separator:
        raise argparse.ArgumentTypeError("a standard pack must be given as PACK_ID=SHA256")
    return pack, digest


def _minutes(text: str) -> int:
    """Return a validity period of 1 to 1440 minutes."""
    if not text.isdigit() or not 1 <= int(text) <= MAX_VALID_MINUTES:
        raise argparse.ArgumentTypeError(
            f"the validity must be a whole number of minutes from 1 to {MAX_VALID_MINUTES}"
        )
    return int(text)


def _issued_at(text: str) -> datetime:
    """Return one UTC instant written to the second, ``YYYY-MM-DDTHH:MM:SSZ``."""
    if _UTC_SECOND.fullmatch(text) is None:
        raise argparse.ArgumentTypeError("--issued-at must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise argparse.ArgumentTypeError("--issued-at must be a valid calendar time") from exc


def _utc_text(instant: datetime) -> str:
    """Write one naive UTC instant to the second, ending in ``Z``."""
    return instant.isoformat(timespec="seconds") + "Z"


def _plan_admission_command(args: argparse.Namespace) -> int:
    """Sign one change set's admission and create the envelope file."""
    changeset = _document(args.changeset, "plan change set")
    if not isinstance(changeset, dict):
        raise ValueError("plan change set must be a JSON object")
    findings = _document(args.findings, "evaluation findings")
    if not isinstance(findings, list):
        raise ValueError("evaluation findings must be a JSON array")
    prior = _document(args.prior_definitions, "prior definitions")
    if not isinstance(prior, dict):
        raise ValueError("prior definitions must be a JSON object")
    packs: dict[str, str] = {}
    for pack, digest in args.pack:
        if pack in packs:
            raise ValueError(f"standard pack {pack!r} is named twice")
        packs[pack] = digest
    issued = args.issued_at or datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    try:
        expires = issued + timedelta(minutes=args.valid_minutes)
    except OverflowError as exc:
        raise ValueError("the validity window ends after the last representable time") from exc
    claim = AdmissionClaim(
        profile_lock_sha256=args.profile_lock_sha256,
        standard_pack_sha256s=packs,
        findings_jcs_sha256=jcs_sha256(findings),
        rigor_foundry_version=__version__,
        issued_at_utc=_utc_text(issued),
        expires_at_utc=_utc_text(expires),
    )
    key = GateKey(
        ed25519=load_ed25519_private_key(args.ed25519_key, label="gate Ed25519 key"),
        ml_dsa_65=load_ml_dsa_65_private_key(args.ml_dsa_65_key, label="gate ML-DSA-65 key"),
        epoch=args.key_epoch,
    )
    admission = emit_plan_admission(
        changeset, claim, key, findings=findings, prior_definitions=prior
    )
    write_new_output(args.out, admission.envelope.decode("utf-8"))
    print(
        json_text(
            {
                "attester_key_id": admission.attester_key_id,
                "changeset_id": admission.changeset_id,
                "envelope": str(args.out),
                "expires_at_utc": claim.expires_at_utc,
                "issued_at_utc": claim.issued_at_utc,
                "key_bundle": admission.key_bundle,
                "plan_admission_attestation_sha256": admission.envelope_sha256,
            }
        ),
        end="",
    )
    return 0


def add_plan_admission_command(subparsers: SubParsers) -> None:
    """Register the plan admission emitter."""
    parser = subparsers.add_parser(
        "plan-admission",
        help=(
            "Check the findings and base definitions of a plan change set and sign its "
            "admission with the operator's rigor_gate Ed25519 and ML-DSA-65 keys."
        ),
    )
    parser.add_argument("--changeset", type=Path, required=True)
    parser.add_argument("--findings", type=Path, required=True)
    parser.add_argument("--prior-definitions", type=Path, required=True)
    parser.add_argument("--profile-lock-sha256", required=True)
    parser.add_argument("--pack", type=_pack, action="append", required=True)
    parser.add_argument("--ed25519-key", type=Path, required=True)
    parser.add_argument("--ml-dsa-65-key", type=Path, required=True)
    parser.add_argument("--key-epoch", type=int, required=True)
    parser.add_argument("--valid-minutes", type=_minutes, required=True)
    parser.add_argument("--issued-at", type=_issued_at)
    parser.add_argument("--out", type=Path, required=True)
    parser.set_defaults(handler=_plan_admission_command)
