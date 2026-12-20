# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt report

"""Carry real signed receipts from the audit command into the generated surfaces."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository
from signing_fixtures import public_key_hex, sign_message
from standards_contract_support import roster, timeline, trust_policy
from standards_support import (
    TIER0_PROFILE_BYTES,
    TIER0_PROFILE_SHA256,
    compile_pack,
    registry_bytes,
)

from rigor_foundry.cli import main
from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256
from rigor_foundry.standards_generation import (
    SURFACE_INVENTORY_SCHEMA,
    GenerationInputs,
    generation_pins,
)
from rigor_foundry.standards_receipt_model import PAYLOAD_SCHEMA, ReceiptPayloadError
from rigor_foundry.standards_receipt_report import ReceiptAuthority, evaluate_receipt
from rigor_foundry.standards_receipt_signers import RECEIPT_SIGNATURE_DOMAIN
from rigor_foundry.standards_record_fields import GenerationRecordError
from rigor_foundry.standards_reviewer_roster import parse_reviewer_roster
from rigor_foundry.standards_surface_policy import packaged_surface_policy
from rigor_foundry.standards_surfaces import evaluate_surfaces
from rigor_foundry.tier0_repository import (
    CommittedTree,
    RemoteFacts,
    RepoKind,
    read_committed_tree,
)

SIGNER = "ordinantia-signer"
REVIEWER = "reviewer-key"
LOCK = "1" * 64
OUTPUT = "PUBLIC-AGENTS.md"
CLOSURE = [{"module": "ordinantia.generators", "sha256": "4" * 64}]
ASSETS = [{"path": "src/ordinantia/data/standards.json", "sha256": "5" * 64}]


@dataclass
class Signed:
    """A real repository with one ORDINANTIA output, its inventory and a signed receipt."""

    tree: CommittedTree
    inventory: bytes
    receipt: bytes


def _build(tmp_path: Path) -> Signed:
    """Commit one ORDINANTIA output and describe it with an inventory and a signed receipt.

    Parameters
    ----------
    tmp_path : Path
        Where the repository goes.

    Returns
    -------
    Signed
        The tree at the output's commit, the inventory bytes and the receipt bytes.
    """
    repository = GitRepository.create(tmp_path / "example")
    repository.write_text("README.md", "# Example\n")
    source = repository.commit()
    text = f"<!-- uwg-generated: effective_profile_lock=sha256:{LOCK} -->\n# Agents\n"
    repository.write_text(OUTPUT, text)
    repository.commit()
    tree = read_committed_tree(GitRunner(), "example", repository.root, RepoKind.FLAGSHIP)
    digest = hashlib.sha256(text.encode()).hexdigest()
    inventory = json.dumps(
        {
            "schema_version": SURFACE_INVENTORY_SCHEMA,
            "repository": "example",
            "commit_sha": tree.revision,
            "entries": [{"path": OUTPUT, "kind": "ordinantia-export", "sha256": digest}],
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
            "revision": "6" * 40,
            "closure": CLOSURE,
            "assets": ASSETS,
            "closure_sha256": jcs_sha256({"assets": ASSETS, "closure": CLOSURE}),
        },
        "invocations": [
            {
                "entry_point": "generate_public_agents_md",
                "mode": "public",
                "output": {"path": OUTPUT, "kind": "ordinantia-export", "sha256": digest},
                "inputs": {
                    "effective_profile_lock_sha256": LOCK,
                    "ecosystem_aggregate_sha256": None,
                },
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


@pytest.fixture
def signed(tmp_path: Path) -> Signed:
    """Return a repository with one ORDINANTIA output and its signed receipt."""
    return _build(tmp_path)


def _authority() -> ReceiptAuthority:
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
    )


def _surfaces(
    signed: Signed, *, pin: str | None = None, authority: ReceiptAuthority | None = None
) -> dict[str, Any]:
    """Return the surfaces block of an audit given the inventory and the receipt.

    Parameters
    ----------
    signed : Signed
        The repository, inventory and receipt.
    pin : str | None
        The pin given for the receipt.
    authority : ReceiptAuthority | None
        The authority passed to the audit; the test authority by default.

    Returns
    -------
    dict[str, Any]
        The block, as JSON would carry it.
    """
    block = evaluate_surfaces(
        signed.tree,
        remote=RemoteFacts(),
        repository="example",
        claims=[],
        policy=packaged_surface_policy(),
        generation=GenerationInputs(signed.inventory, None, (), (), signed.receipt, pin),
        receipt_authority=authority or _authority(),
    )
    loaded: dict[str, Any] = json.loads(json.dumps(block))
    return loaded


def test_a_signed_receipt_is_reported_but_never_accepted(signed: Signed) -> None:
    """The packaged roster enrols no signer and no input is verified, so nothing is accepted."""
    block = _surfaces(signed)
    receipt = block["generated"]["receipt"]
    assert receipt == {
        "sha256": hashlib.sha256(signed.receipt).hexdigest(),
        "pinned": False,
        "signature_problems": ["receipt-signer-unauthorised"],
        "reasons": [
            {
                "code": "receipt-inputs-unverified",
                "detail": "no input is held against independent evidence yet",
            }
        ],
        "generator": "unassessed",
        "owner": "owner-unverified",
        "inputs": "unverified",
        "accepted": False,
    }
    codes = [reason["code"] for reason in block["reasons"]]
    assert "surfaces-receipt-unpinned" in codes
    assert "surfaces-receipt-not-accepted" in codes
    detail = next(
        r["detail"] for r in block["reasons"] if r["code"] == "surfaces-receipt-not-accepted"
    )
    assert detail == "the ORDINANTIA receipt has 1 signature problems and 1 refusals"
    assert block["generated"]["coverage"]["unassessed"] == [{"path": OUTPUT}]
    assert block["complete"] is False


def test_the_assessment_refusals_are_carried_into_the_report(signed: Signed) -> None:
    """A receipt held against another repository name reports the refusal first."""
    block = evaluate_surfaces(
        signed.tree,
        remote=RemoteFacts(),
        repository="other",
        claims=[],
        policy=packaged_surface_policy(),
        generation=GenerationInputs(signed.inventory, None, (), (), signed.receipt, None),
        receipt_authority=_authority(),
    )
    loaded: dict[str, Any] = json.loads(json.dumps(block))
    reasons = loaded["generated"]["receipt"]["reasons"]
    assert [reason["code"] for reason in reasons] == [
        "receipt-repository-mismatch",
        "receipt-inputs-unverified",
    ]
    detail = next(
        r["detail"] for r in loaded["reasons"] if r["code"] == "surfaces-receipt-not-accepted"
    )
    assert detail == "the ORDINANTIA receipt has 1 signature problems and 2 refusals"


def test_a_capture_after_the_audit_instant_is_refused_by_the_signature_check(
    signed: Signed,
) -> None:
    """The payload's capture time and the audit's instant reach the signature check apart."""
    times = timeline()
    reviewers = parse_reviewer_roster(roster(("alice", ["alice@example.org"], [REVIEWER])))
    earlier = signed.tree.commit_record().committed_at - timedelta(minutes=1)
    authority = ReceiptAuthority(trust_policy(times, SIGNER, REVIEWER), reviewers, earlier)
    receipt = _surfaces(signed, authority=authority)["generated"]["receipt"]
    assert receipt["signature_problems"] == ["receipt-captured-in-future"]


def test_without_a_trust_policy_the_authority_is_missing(signed: Signed) -> None:
    """An audit with no review trust policy cannot authenticate any signer."""
    authority = ReceiptAuthority(None, None, datetime.now(UTC) + timedelta(minutes=1))
    receipt = _surfaces(signed, authority=authority)["generated"]["receipt"]
    assert receipt["signature_problems"] == ["receipt-authority-missing"]


def test_a_matching_pin_is_recorded_and_another_refuses_the_run(signed: Signed) -> None:
    """The pin must be the receipt's digest; the report says whether one was given."""
    digest = hashlib.sha256(signed.receipt).hexdigest()
    assert _surfaces(signed, pin=digest)["generated"]["receipt"]["pinned"] is True
    with pytest.raises(GenerationRecordError, match="does not have its given pin"):
        _surfaces(signed, pin="0" * 64)


def test_a_receipt_needs_an_inventory_and_the_audit_authority(signed: Signed) -> None:
    """A receipt alone, or one evaluated without authority, refuses the run."""
    alone = GenerationInputs(None, None, (), (), signed.receipt, None)
    with pytest.raises(GenerationRecordError, match="needs a surface inventory"):
        evaluate_surfaces(
            signed.tree,
            remote=RemoteFacts(),
            repository="example",
            claims=[],
            policy=packaged_surface_policy(),
            generation=alone,
            receipt_authority=_authority(),
        )
    inputs = GenerationInputs(signed.inventory, None, (), (), signed.receipt, None)
    with pytest.raises(GenerationRecordError, match="needs the audit's authority"):
        evaluate_surfaces(
            signed.tree,
            remote=RemoteFacts(),
            repository="example",
            claims=[],
            policy=packaged_surface_policy(),
            generation=inputs,
        )


def test_a_malformed_receipt_refuses_the_run(signed: Signed) -> None:
    """A receipt not in the frozen shape is refused before anything is reported."""
    document = json.loads(signed.receipt)
    document["payload"]["extra"] = None
    broken = Signed(signed.tree, signed.inventory, json.dumps(document).encode())
    with pytest.raises(ReceiptPayloadError, match="must hold exactly"):
        _surfaces(broken)


def test_no_receipt_adds_no_report_and_no_reason(signed: Signed) -> None:
    """Without a receipt the generated surfaces and their reasons are as before."""
    assert evaluate_receipt(
        None, signed.tree, repository="example", inventory=None, authority=None
    ) == (None, [])
    block = evaluate_surfaces(
        signed.tree,
        remote=RemoteFacts(),
        repository="example",
        claims=[],
        policy=packaged_surface_policy(),
        generation=GenerationInputs(signed.inventory),
    )
    loaded: dict[str, Any] = json.loads(json.dumps(block))
    assert "receipt" not in loaded["generated"]
    assert not [r for r in loaded["reasons"] if r["code"].startswith("surfaces-receipt")]


def test_the_receipt_pin_enters_the_dry_run_rule() -> None:
    """A supplied receipt contributes its given pin against RIGOR's, which is none."""
    pins = generation_pins(GenerationInputs(b"{}", None, (), (), b"{}", "a" * 64))
    assert ("the ORDINANTIA receipt", "a" * 64, None) in pins
    assert not [
        pin
        for pin in generation_pins(GenerationInputs(b"{}"))
        if pin[0] == "the ORDINANTIA receipt"
    ]


def _command(tmp_path: Path, signed: Signed, *extra: str) -> list[str]:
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


def test_the_command_reports_a_supplied_receipt(tmp_path: Path, signed: Signed) -> None:
    """The command reads the receipt and reports it; without a trust policy no signer is held.

    The test registry and Tier 0 profile are not RIGOR's pinned ones, so the command
    runs as a dry run.
    """
    out = tmp_path / "result.json"
    receipt_path = str(tmp_path / "receipt.json")
    command = _command(
        tmp_path, signed, "--ordinantia-receipt", receipt_path, "--dry-run", "--out", str(out)
    )
    assert main(command) == 0
    receipt = json.loads(out.read_text(encoding="utf-8"))["surfaces"]["generated"]["receipt"]
    assert receipt["sha256"] == hashlib.sha256(signed.receipt).hexdigest()
    assert receipt["signature_problems"] == ["receipt-authority-missing"]
    assert receipt["pinned"] is False
    assert receipt["accepted"] is False


def test_the_command_admits_a_receipt_pin_only_in_a_dry_run(
    tmp_path: Path, signed: Signed, capsys: pytest.CaptureFixture[str]
) -> None:
    """A pin without its receipt is refused, and any pin outside a dry run."""
    receipt = str(tmp_path / "receipt.json")
    digest = hashlib.sha256(signed.receipt).hexdigest()
    pin = ("--ordinantia-receipt-sha256", digest)
    assert main(_command(tmp_path, signed, *pin, "--dry-run")) == 2
    assert "names no --ordinantia-receipt" in capsys.readouterr().err
    assert main(_command(tmp_path, signed, "--ordinantia-receipt", receipt, *pin)) == 2
    assert "admitted only in a dry run" in capsys.readouterr().err
    out = tmp_path / "dry.json"
    command = _command(
        tmp_path, signed, "--ordinantia-receipt", receipt, *pin, "--dry-run", "--out", str(out)
    )
    assert main(command) == 0
    report = json.loads(out.read_text(encoding="utf-8"))["surfaces"]["generated"]["receipt"]
    assert report["pinned"] is True


def test_the_command_holds_the_signer_to_the_assessment_authority(
    tmp_path: Path, signed: Signed
) -> None:
    """With a trust policy and a reviewer roster the signer is found but not enrolled."""
    times = timeline()
    roster_bytes = roster(("alice", ["alice@example.org"], [REVIEWER]))
    policy = trust_policy(times, SIGNER, REVIEWER)
    (tmp_path / "roster.json").write_bytes(roster_bytes)
    (tmp_path / "policy.json").write_text(json.dumps(policy.to_dict()), encoding="utf-8")
    out = tmp_path / "result.json"
    command = _command(
        tmp_path,
        signed,
        "--ordinantia-receipt",
        str(tmp_path / "receipt.json"),
        "--reviewer-roster",
        str(tmp_path / "roster.json"),
        "--reviewer-roster-sha256",
        hashlib.sha256(roster_bytes).hexdigest(),
        "--review-trust-policy",
        str(tmp_path / "policy.json"),
        "--review-trust-policy-digest",
        policy.policy_digest,
        "--dry-run",
        "--out",
        str(out),
    )
    assert main(command) == 0
    receipt = json.loads(out.read_text(encoding="utf-8"))["surfaces"]["generated"]["receipt"]
    assert receipt["signature_problems"] == ["receipt-signer-unauthorised"]
