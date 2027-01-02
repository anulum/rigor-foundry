# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the standards-audit command
"""Register ``rigor standards-audit``: one repository commit against the pinned StandardPacks."""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Final

from .cli_parsers import SubParsers
from .cra_sbom import read_import_file
from .git_provenance import GitTrustPolicy
from .jcs import load_json_document
from .safe_output import write_new_output
from .standards_applicability import parse_repository_profile
from .standards_audit import (
    StandardsAssessments,
    StandardsBase,
    StandardsClaims,
    StandardsInputs,
    StandardsPublication,
    audit_standards,
)
from .standards_base import PINNED_PR_BASE_SHA256, PINNED_RELEASE_BASE_SHA256
from .standards_claims import PINNED_EVIDENCE_MAP_SHA256, parse_practice_mapping
from .standards_contract import (
    PINNED_ADAPTER_LOCKS_SHA256,
    PINNED_REVIEW_TRUST_POLICY_DIGEST,
    PINNED_REVIEWER_ROSTER_SHA256,
)
from .standards_generation import GenerationInputs
from .standards_publication import PINNED_PUBLICATION_DECISION_SHA256
from .standards_receipt_model import ReceiptInputs
from .standards_registry import PINNED_REGISTRY_SHA256, read_registry, scope_domains
from .standards_release import PINNED_SIGSTORE_ROOT_SHA256, PinnedInput, ReleaseInputs
from .standards_release_records import (
    PINNED_CALLEE_POLICY_SHA256,
    PINNED_GH_VERIFICATION_RECORD_SHA256,
    PINNED_RELEASE_ASSETS_SHA256,
    PINNED_RELEASE_SCOPE_SHA256,
    PINNED_RELEASE_VERIFICATION_SHA256,
)
from .tier0_audit_cli import Tier0Run, add_tier0_input_arguments, tier0_run
from .trust import VerificationTrustStore
from .verification_policy import OfflineTrustPolicy

MAX_DOCUMENT_BYTES: Final = 4 * 1024 * 1024


def _read(path: Path, label: str) -> tuple[object, str]:
    """Return one strict JSON input and its SHA-256."""
    payload, digest = read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label=label)
    return load_json_document(payload, label=label), digest


def _claims(args: argparse.Namespace, run: Tier0Run) -> StandardsClaims | None:
    """Return the standards profile the arguments name, with its binding and mappings."""
    mappings = {
        mapping.sha256: mapping
        for mapping in (
            parse_practice_mapping(
                read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="mapping")[0]
            )
            for path in args.practice_mapping
        )
    }
    evidence_map = (
        None
        if args.evidence_map is None
        else read_import_file(args.evidence_map, maximum_bytes=MAX_DOCUMENT_BYTES, label="map")[0]
    )
    if args.standards_profile_path is not None:
        data = run.committed.blob(args.standards_profile_path)
        if data is None:
            raise ValueError(f"{args.standards_profile_path} is not in the audited commit")
        bound = True
    elif args.standards_profile is not None:
        data = read_import_file(
            args.standards_profile, maximum_bytes=MAX_DOCUMENT_BYTES, label="standards profile"
        )[0]
        bound = False
    else:
        if mappings or evidence_map is not None:
            raise ValueError("--practice-mapping and --evidence-map need a standards profile")
        return None
    return StandardsClaims(
        profile_data=data,
        bound=bound,
        mappings=mappings,
        evidence_map_data=evidence_map,
        evidence_map_sha256=args.evidence_map_sha256,
    )


def _bytes(path: Path | None, label: str) -> bytes | None:
    """Return one optional input's exact bytes."""
    if path is None:
        return None
    return read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label=label)[0]


def _assessments(args: argparse.Namespace) -> StandardsAssessments | None:
    """Return the signed assessments and their authority, with the audit's own instant."""
    named = (
        args.control_assessment,
        args.reviewer_roster,
        args.review_trust_policy,
        args.adapter_locks,
    )
    pins = (
        args.reviewer_roster_sha256,
        args.review_trust_policy_digest,
        args.adapter_locks_sha256,
    )
    if not any(named) and pins == (
        PINNED_REVIEWER_ROSTER_SHA256,
        PINNED_REVIEW_TRUST_POLICY_DIGEST,
        PINNED_ADAPTER_LOCKS_SHA256,
    ):
        return None
    policy = (
        None
        if args.review_trust_policy is None
        else OfflineTrustPolicy.from_dict(
            _read(args.review_trust_policy, "review trust policy")[0]
        )
    )
    return StandardsAssessments(
        documents=[
            read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="control assessment")[0]
            for path in args.control_assessment
        ],
        roster_data=_bytes(args.reviewer_roster, "reviewer roster"),
        roster_sha256=args.reviewer_roster_sha256,
        trust_policy=policy,
        trust_policy_digest=args.review_trust_policy_digest,
        adapter_locks_data=_bytes(args.adapter_locks, "adapter locks"),
        adapter_locks_sha256=args.adapter_locks_sha256,
    )


def _publication(args: argparse.Namespace) -> StandardsPublication | None:
    """Return the publication decision and its pin, when either is named."""
    if (
        args.publication_decision is None
        and args.publication_decision_sha256 == PINNED_PUBLICATION_DECISION_SHA256
    ):
        return None
    return StandardsPublication(
        data=_bytes(args.publication_decision, "publication decision"),
        sha256=args.publication_decision_sha256,
    )


def _bases(args: argparse.Namespace) -> list[StandardsBase]:
    """Return the supplied base records with their pins, refusing a pin without its record."""
    bases: list[StandardsBase] = []
    for path, pin, own_pin, pull_request, option in (
        (
            args.release_base,
            args.release_base_sha256,
            PINNED_RELEASE_BASE_SHA256,
            False,
            "release",
        ),
        (args.pr_base, args.pr_base_sha256, PINNED_PR_BASE_SHA256, True, "pr"),
    ):
        if path is None:
            if pin != own_pin:
                raise ValueError(f"--{option}-base-sha256 names no --{option}-base record")
            continue
        data = read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="base record")[0]
        bases.append(StandardsBase(data=data, pull_request=pull_request, sha256=pin))
    return bases


_RELEASE_INPUTS: Final = (
    ("scope", "release_scope", "release scope record", PINNED_RELEASE_SCOPE_SHA256),
    (
        "verification",
        "release_verification",
        "release verification packet",
        PINNED_RELEASE_VERIFICATION_SHA256,
    ),
    ("assets", "release_assets", "release assets record", PINNED_RELEASE_ASSETS_SHA256),
    (
        "gh_record",
        "gh_verification_record",
        "gh verification record",
        PINNED_GH_VERIFICATION_RECORD_SHA256,
    ),
    ("callee_policy", "callee_policy", "callee policy", PINNED_CALLEE_POLICY_SHA256),
    ("root", "sigstore_root", "Sigstore root", PINNED_SIGSTORE_ROOT_SHA256),
)


def _release(args: argparse.Namespace) -> ReleaseInputs:
    """Return the release gate's inputs with their pins, refusing a pin without its input."""
    fields: dict[str, PinnedInput] = {}
    for field, option, label, own_pin in _RELEASE_INPUTS:
        path, pin = getattr(args, option), getattr(args, f"{option}_sha256")
        if path is None:
            if pin != own_pin:
                flag = option.replace("_", "-")
                raise ValueError(f"--{flag}-sha256 names no --{flag}")
            continue
        data = read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label=label)[0]
        fields[field] = PinnedInput(data, pin)
    bundles = tuple(
        read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="release bundle")[0]
        for path in args.release_bundle
    )
    return ReleaseInputs(**fields, bundles=bundles)


def _generation(args: argparse.Namespace) -> GenerationInputs:
    """Return the surface inventory, generation records and ORDINANTIA receipt with their pins."""
    if args.surface_inventory is None and args.surface_inventory_sha256 is not None:
        raise ValueError("--surface-inventory-sha256 names no --surface-inventory")
    inventory = (
        None
        if args.surface_inventory is None
        else read_import_file(
            args.surface_inventory, maximum_bytes=MAX_DOCUMENT_BYTES, label="surface inventory"
        )[0]
    )
    records = tuple(
        read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="generation record")[0]
        for path in args.generation_record
    )
    return GenerationInputs(
        inventory,
        args.surface_inventory_sha256,
        records,
        tuple(args.generation_record_sha256),
        _receipt(args),
    )


def _optional(args: argparse.Namespace, option: str, label: str) -> bytes | None:
    """Read one optional receipt document, refusing a pin given without it.

    Parameters
    ----------
    args : argparse.Namespace
        The parsed command line.
    option : str
        The option's attribute name; its pin is ``{option}_sha256``.
    label : str
        The document's name for the import bounds.

    Returns
    -------
    bytes | None
        The document's bytes, or ``None`` when it is not given.

    Raises
    ------
    ValueError
        When a pin is given without its document.
    """
    path = getattr(args, option)
    if path is None and getattr(args, f"{option}_sha256") is not None:
        flag = option.replace("_", "-")
        raise ValueError(f"--{flag}-sha256 names no --{flag}")
    if path is None:
        return None
    data: bytes = read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label=label)[0]
    return data


def _receipt(args: argparse.Namespace) -> ReceiptInputs | None:
    """Return the ORDINANTIA receipt and the evidence for its inputs, with their pins.

    Parameters
    ----------
    args : argparse.Namespace
        The parsed command line.

    Returns
    -------
    ReceiptInputs | None
        The receipt with its profile and public inventory, or ``None`` without one.

    Raises
    ------
    ValueError
        When a pin is given without its document, or evidence without a receipt.
    """
    receipt = _optional(args, "ordinantia_receipt", "ORDINANTIA receipt")
    profile = _optional(args, "ordinantia_profile", "ORDINANTIA profile")
    public = _optional(args, "public_inventory", "public inventory")
    if receipt is None:
        if profile is not None or public is not None:
            raise ValueError(
                "--ordinantia-profile and --public-inventory need --ordinantia-receipt"
            )
        return None
    return ReceiptInputs(
        receipt,
        args.ordinantia_receipt_sha256,
        profile,
        args.ordinantia_profile_sha256,
        public,
        args.public_inventory_sha256,
    )


def _run(
    args: argparse.Namespace, *, git_policy: Callable[[argparse.Namespace], GitTrustPolicy]
) -> int:
    """Audit the commit and print or write its ``rigor.standards.v1`` result.

    The audit's own instant is read from the clock once, before any input, and
    every time check of the audit uses it.
    """
    audited_at = datetime.now(UTC)
    run = tier0_run(args, git_policy)
    registry_data = read_import_file(
        args.registry, maximum_bytes=MAX_DOCUMENT_BYTES, label="standards registry"
    )[0]
    profile, profile_digest = None, None
    if args.repository_profile is not None:
        document, profile_digest = _read(args.repository_profile, "repository profile")
        registry = read_registry(registry_data, expected_sha256=args.registry_sha256)
        profile = parse_repository_profile(
            document, kinds=registry.kinds, domains=scope_domains(registry.packs)
        )
    trust_store = None
    if args.trust_store is not None:
        trust_store = VerificationTrustStore.from_dict(_read(args.trust_store, "trust store")[0])
    decisions = frozenset(
        read_import_file(path, maximum_bytes=MAX_DOCUMENT_BYTES, label="owner decision")[1]
        for path in args.owner_decision
    )
    with run.committed.runner.series():
        result = audit_standards(
            StandardsInputs(
                tier0=run.result,
                tree=run.committed,
                registry_data=registry_data,
                registry_sha256=args.registry_sha256,
                packs=[_read(path, "StandardPack")[0] for path in args.pack],
                profile=profile,
                profile_sha256=profile_digest,
                trust_store=trust_store,
                decision_digests=decisions,
                dry_run=args.dry_run,
                audited_at=audited_at,
                claims=_claims(args, run),
                assessments=_assessments(args),
                publication=_publication(args),
                bases=_bases(args),
                release=_release(args),
                generation=_generation(args),
                remote=run.remote,
            )
        )
    text = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    if args.out is None:
        print(text, end="")
    else:
        write_new_output(args.out, text)
    return 0


def add_standards_audit_command(
    subparsers: SubParsers,
    add_git_arguments: Callable[[argparse.ArgumentParser], None],
    git_policy: Callable[[argparse.Namespace], GitTrustPolicy],
) -> None:
    """Register the standards audit of one repository commit with the shared Git controls."""
    parser = subparsers.add_parser(
        "standards-audit",
        help=(
            "Audit one repository commit against the StandardPacks of the pinned standards "
            "registry and the standards it claims, with the result of the "
            "repository profile computed in the same run; no control passes without a "
            "pack-signing binding."
        ),
    )
    add_tier0_input_arguments(parser)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--registry-sha256", default=PINNED_REGISTRY_SHA256)
    parser.add_argument("--pack", type=Path, action="append", default=[])
    parser.add_argument("--trust-store", type=Path)
    parser.add_argument("--owner-decision", type=Path, action="append", default=[])
    claims = parser.add_mutually_exclusive_group()
    claims.add_argument(
        "--standards-profile-path",
        help="The standards profile's path in the audited commit; its claims are bound to it.",
    )
    claims.add_argument(
        "--standards-profile",
        type=Path,
        help="A standards profile file; its claims are not bound to the commit.",
    )
    parser.add_argument("--practice-mapping", type=Path, action="append", default=[])
    parser.add_argument(
        "--evidence-map",
        type=Path,
        help="The standards evidence map, maintained outside RIGOR; refused unless pinned.",
    )
    parser.add_argument("--evidence-map-sha256", default=PINNED_EVIDENCE_MAP_SHA256)
    parser.add_argument(
        "--control-assessment",
        type=Path,
        action="append",
        default=[],
        help="A signed assessment of one control, held to its evidence contract.",
    )
    parser.add_argument("--reviewer-roster", type=Path)
    parser.add_argument("--reviewer-roster-sha256", default=PINNED_REVIEWER_ROSTER_SHA256)
    parser.add_argument("--review-trust-policy", type=Path)
    parser.add_argument("--review-trust-policy-digest", default=PINNED_REVIEW_TRUST_POLICY_DIGEST)
    parser.add_argument("--adapter-locks", type=Path)
    parser.add_argument("--adapter-locks-sha256", default=PINNED_ADAPTER_LOCKS_SHA256)
    parser.add_argument(
        "--publication-decision",
        type=Path,
        help="The owner's publication decision for the commit; current only when pinned.",
    )
    parser.add_argument(
        "--publication-decision-sha256", default=PINNED_PUBLICATION_DECISION_SHA256
    )
    base = parser.add_mutually_exclusive_group()
    base.add_argument(
        "--release-base",
        type=Path,
        help=(
            "The release-base record selecting the previous release for the commit; the "
            "header years are compared against it, with authority only when pinned."
        ),
    )
    base.add_argument(
        "--pr-base",
        type=Path,
        help=(
            "The pull-request base record for the commit as the pull request's exact head; "
            "the header years are compared against it, with authority only when pinned."
        ),
    )
    parser.add_argument("--release-base-sha256", default=PINNED_RELEASE_BASE_SHA256)
    parser.add_argument("--pr-base-sha256", default=PINNED_PR_BASE_SHA256)
    for _field, option, label, own_pin in _RELEASE_INPUTS:
        flag = option.replace("_", "-")
        parser.add_argument(
            f"--{flag}",
            type=Path,
            help=f"The {label} for the R02 release gate; authoritative only when pinned.",
        )
        parser.add_argument(f"--{flag}-sha256", default=own_pin)
    parser.add_argument(
        "--release-bundle",
        type=Path,
        action="append",
        default=[],
        help="A Sigstore bundle the release verification packet names; repeat for each.",
    )
    parser.add_argument(
        "--surface-inventory",
        type=Path,
        help="The surface inventory of generated and published outputs; diagnostic until pinned.",
    )
    parser.add_argument("--surface-inventory-sha256")
    parser.add_argument(
        "--generation-record",
        type=Path,
        action="append",
        default=[],
        help="A record of how the conformance generator produced its outputs; repeat for each.",
    )
    parser.add_argument(
        "--generation-record-sha256",
        action="append",
        default=[],
        help="The SHA-256 of one supplied generation record; each pin names exactly one.",
    )
    parser.add_argument(
        "--ordinantia-receipt",
        type=Path,
        help="A signed ORDINANTIA regeneration receipt; diagnostic until RIGOR pins one.",
    )
    parser.add_argument("--ordinantia-receipt-sha256")
    parser.add_argument(
        "--ordinantia-profile",
        type=Path,
        help="ORDINANTIA's repository profile, the evidence for a receipt's profile lock.",
    )
    parser.add_argument("--ordinantia-profile-sha256")
    parser.add_argument(
        "--public-inventory",
        type=Path,
        help="The P12 public repository inventory, the evidence for a receipt's count.",
    )
    parser.add_argument("--public-inventory-sha256")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Admit dry-run packs; the result is labelled a dry run and binds nothing.",
    )
    parser.add_argument("--out", type=Path)
    add_git_arguments(parser)
    parser.set_defaults(handler=partial(_run, git_policy=git_policy))
