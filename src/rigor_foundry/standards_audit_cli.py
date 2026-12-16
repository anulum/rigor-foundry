# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards-audit command
"""Register ``rigor standards-audit``: one repository commit against the pinned StandardPacks."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Final

from .cra_sbom import read_import_file
from .jcs import load_json_document
from .safe_output import write_new_output
from .standards_applicability import parse_repository_profile
from .standards_audit import StandardsInputs, audit_standards
from .standards_registry import PINNED_REGISTRY_SHA256, parse_registry
from .trust import VerificationTrustStore

MAX_DOCUMENT_BYTES: Final = 4 * 1024 * 1024


def _read(path: Path, label: str) -> tuple[object, str]:
    """Return one strict JSON input and its SHA-256."""
    payload, digest = read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label=label)
    return load_json_document(payload, label=label), digest


def _run(args: argparse.Namespace) -> int:
    """Audit the commit and print or write its ``rigor.standards.v1`` result."""
    tier0, tier0_digest = _read(args.tier0_result, "Tier 0 result")
    registry_bytes, registry_digest = read_import_file(
        args.registry, maximum_bytes=MAX_DOCUMENT_BYTES, label="standards registry"
    )
    registry = parse_registry(registry_bytes, expected_sha256=args.registry_sha256)
    profile, profile_digest = None, None
    if args.repository_profile is not None:
        document, profile_digest = _read(args.repository_profile, "repository profile")
        profile = parse_repository_profile(document)
    trust_store = None
    if args.trust_store is not None:
        trust_store = VerificationTrustStore.from_dict(_read(args.trust_store, "trust store")[0])
    decisions = frozenset(
        read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="owner decision")[1]
        for path in args.owner_decision
    )
    if not isinstance(tier0, dict):
        raise ValueError("the Tier 0 result is not a JSON object")
    result = audit_standards(
        StandardsInputs(
            tier0_result=tier0,
            tier0_result_sha256=tier0_digest,
            registry=registry,
            registry_sha256=registry_digest,
            packs=[_read(path, "StandardPack")[0] for path in args.pack],
            profile=profile,
            profile_sha256=profile_digest,
            trust_store=trust_store,
            decision_digests=decisions,
            dry_run=args.dry_run,
        )
    )
    text = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    if args.out is None:
        print(text, end="")
    else:
        write_new_output(args.out, text)
    return 0


def add_standards_audit_command(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the standards audit of one repository commit."""
    parser = subparsers.add_parser(
        "standards-audit",
        help=(
            "Audit one repository commit against the StandardPacks of the pinned standards "
            "registry, joined to its Tier 0 result; no control passes without a pack-signing "
            "binding."
        ),
    )
    parser.add_argument("--tier0-result", type=Path, required=True)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--registry-sha256", default=PINNED_REGISTRY_SHA256)
    parser.add_argument("--pack", type=Path, action="append", default=[])
    parser.add_argument("--repository-profile", type=Path)
    parser.add_argument("--trust-store", type=Path)
    parser.add_argument("--owner-decision", type=Path, action="append", default=[])
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Admit dry-run packs; the result is labelled a dry run and binds nothing.",
    )
    parser.add_argument("--out", type=Path)
    parser.set_defaults(handler=_run)
