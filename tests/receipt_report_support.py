# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt report

"""Real repositories, signed receipts and authorities shared by the receipt report tests."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from repository_audit_git_repository import GitRepository
from signing_fixtures import public_key_hex, sign_message
from standards_contract_support import roster, timeline, trust_policy
from standards_support import (
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    registry_bytes,
)

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256
from rigor_foundry.standards_generation import (
    SURFACE_INVENTORY_SCHEMA,
)
from rigor_foundry.standards_receipt_model import (
    PAYLOAD_SCHEMA,
)
from rigor_foundry.standards_receipt_report import ReceiptAuthority
from rigor_foundry.standards_receipt_signers import (
    RECEIPT_SIGNATURE_DOMAIN,
    SIGNER_ROSTER_SCHEMA,
    parse_receipt_signer_roster,
)
from rigor_foundry.standards_reviewer_roster import parse_reviewer_roster
from rigor_foundry.tier0_repository import (
    CommittedTree,
    RepoKind,
    read_committed_tree,
)

SIGNER = "ordinantia-signer"
REVIEWER = "reviewer-key"
PROFILE: dict[str, Any] = {"repository": "example", "production_k2_release_attested": False}
LOCK = jcs_sha256(PROFILE)
REVISION = "6" * 40
OUTPUT = "PUBLIC-AGENTS.md"
CLOSURE = [{"module": "ordinantia.generators", "sha256": "4" * 64}]
ASSETS = [{"path": "src/ordinantia/data/standards.json", "sha256": "5" * 64}]


@dataclass
class Signed:
    """A real repository with one ORDINANTIA output, its inventory and a signed receipt."""

    tree: CommittedTree
    inventory: bytes
    receipt: bytes


def build_signed(
    tmp_path: Path,
    *,
    extra: tuple[dict[str, str], ...] = (),
    profile: dict[str, Any] | None = None,
    decisions: tuple[str, ...] | None = None,
) -> Signed:
    """Commit one ORDINANTIA output and describe it with an inventory and a signed receipt.

    Parameters
    ----------
    tmp_path : Path
        Where the repository goes.
    extra : tuple[dict[str, str], ...]
        Further inventory entries of other kinds.
    profile : dict[str, Any] | None
        The ORDINANTIA profile whose digest is the receipt's lock; the test profile
        by default.
    decisions : tuple[str, ...] | None
        When given, the output is a compliance document naming these decisions;
        otherwise it is a public agents document.

    Returns
    -------
    Signed
        The tree at the output's commit, the inventory bytes and the receipt bytes.
    """
    repository = GitRepository.create(tmp_path / "example")
    repository.write_text("README.md", "# Example\n")
    source = repository.commit()
    lock = jcs_sha256(PROFILE if profile is None else profile)
    output = OUTPUT if decisions is None else "COMPLIANCE.md"
    text = f"<!-- uwg-generated: effective_profile_lock=sha256:{lock} -->\n# Document\n"
    repository.write_text(output, text)
    repository.commit()
    tree = read_committed_tree(GitRunner(), "example", repository.root, RepoKind.FLAGSHIP)
    digest = hashlib.sha256(text.encode()).hexdigest()
    inventory = json.dumps(
        {
            "schema_version": SURFACE_INVENTORY_SCHEMA,
            "repository": "example",
            "commit_sha": tree.revision,
            "entries": [
                {"path": output, "kind": "ordinantia-export", "sha256": digest},
                *extra,
            ],
        }
    ).encode()
    captured = tree.commit_record().committed_at.astimezone(UTC)
    payload: dict[str, Any] = {
        "schema_version": PAYLOAD_SCHEMA,
        "subject": {
            "repository": "anulum/example",
            "audited_commit": tree.revision,
            "source_revision": source,
            "inventory_sha256": hashlib.sha256(inventory).hexdigest(),
        },
        "generator": {
            "name": "ordinantia",
            "version": "0.9.0",
            "revision": REVISION,
            "closure": CLOSURE,
            "assets": ASSETS,
            "closure_sha256": jcs_sha256({"assets": ASSETS, "closure": CLOSURE}),
        },
        "invocations": [
            {
                "entry_point": "generate_public_agents_md"
                if decisions is None
                else "generate_compliance_md",
                "mode": "public",
                "output": {"path": output, "kind": "ordinantia-export", "sha256": digest},
                "inputs": {
                    "effective_profile_lock_sha256": lock,
                    "ecosystem_aggregate_sha256": None,
                }
                | (
                    {}
                    if decisions is None
                    else {
                        "existing_text": None,
                        "reuse_toml_blob_id": None,
                        "decision_digests": sorted(decisions),
                    }
                ),
            }
        ],
        "captured_at": captured.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    signature = {
        "key_id": SIGNER,
        "public_key_hex": public_key_hex(SIGNER),
        "signature_hex": sign_message(SIGNER, RECEIPT_SIGNATURE_DOMAIN, jcs_sha256(payload)),
    }
    receipt = canonical_json_bytes({"payload": payload, "signature": signature})
    return Signed(tree, inventory, receipt)


def trusting_authority() -> ReceiptAuthority:
    """Return a test trust policy that holds the signer, a reviewer roster and an instant.

    Returns
    -------
    ReceiptAuthority
        Authority whose signer is trusted by the policy but enrolled in no packaged
        roster, so it never authorises a receipt.
    """
    times = timeline()
    reviewers = parse_reviewer_roster(roster(("alice", ["alice@example.org"], [REVIEWER])))
    return ReceiptAuthority(
        trust_policy(times, SIGNER, REVIEWER),
        reviewers,
        datetime.now(UTC) + timedelta(minutes=1),
        frozenset(),
    )


def audit_command(tmp_path: Path, signed: Signed, *extra: str) -> list[str]:
    """Return a standards-audit command over the test registry for the signed tree.

    Parameters
    ----------
    tmp_path : Path
        Where the command's input files are written.
    signed : Signed
        The repository, inventory and receipt.
    *extra : str
        Further arguments.

    Returns
    -------
    list[str]
        The command line.
    """
    files = {
        "standards.json": registry_bytes(),
        "tier0-profile.json": TIER0_PROFILE_BYTES,
        "core.json": json.dumps(compile_pack("core")).encode(),
        "domain.json": json.dumps(compile_pack("domain")).encode(),
        "inventory.json": signed.inventory,
        "receipt.json": signed.receipt,
    }
    for name, content in files.items():
        (tmp_path / name).write_bytes(content)
    return [
        "standards-audit",
        "--profile",
        str(tmp_path / "tier0-profile.json"),
        "--profile-sha256",
        TIER0_PROFILE_SHA256,
        "--repository",
        str(signed.tree.path),
        "--name",
        "example",
        "--registry",
        str(tmp_path / "standards.json"),
        "--registry-sha256",
        hashlib.sha256(registry_bytes()).hexdigest(),
        "--pack",
        str(tmp_path / "core.json"),
        "--pack",
        str(tmp_path / "domain.json"),
        "--surface-inventory",
        str(tmp_path / "inventory.json"),
        *extra,
    ]


def accepting_authority(decisions: frozenset[str] = frozenset()) -> ReceiptAuthority:
    """Return authority with a test roster enrolling the signer and a test generator list.

    The roster and the list exist only here; the audit always uses RIGOR's own.

    Parameters
    ----------
    decisions : frozenset[str]
        The audit's owner decisions.

    Returns
    -------
    ReceiptAuthority
        Authority under which a well-formed, fully verified receipt is accepted.
    """
    data = json.dumps(
        {
            "schema_version": SIGNER_ROSTER_SCHEMA,
            "signers": [{"key_id": SIGNER, "public_key_hex": public_key_hex(SIGNER)}],
        }
    ).encode()
    signers = parse_receipt_signer_roster(data, expected_sha256=hashlib.sha256(data).hexdigest())
    base = trusting_authority()
    closure = jcs_sha256({"assets": ASSETS, "closure": CLOSURE})
    return ReceiptAuthority(
        base.policy,
        base.reviewers,
        base.audited_at,
        decisions,
        signers=signers,
        generators=frozenset({(REVISION, closure)}),
    )
