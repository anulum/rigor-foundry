# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt report

"""Accept fully verified receipts and cover only their outputs, through the library and the command."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from receipt_report_support import (
    OUTPUT,
    PROFILE,
    Signed,
    accepting_authority,
    audit_command,
    build_signed,
)

from rigor_foundry.cli import main
from rigor_foundry.jcs import canonical_json_bytes
from rigor_foundry.standards_generation import (
    GenerationInputs,
    parse_surface_inventory,
)
from rigor_foundry.standards_receipt_model import (
    ReceiptInputs,
)
from rigor_foundry.standards_receipt_report import ReceiptAuthority, evaluate_receipt
from rigor_foundry.standards_record_fields import GenerationRecordError
from rigor_foundry.standards_surface_policy import packaged_surface_policy
from rigor_foundry.standards_surfaces import evaluate_surfaces
from rigor_foundry.tier0_repository import (
    RemoteFacts,
)


@pytest.fixture
def signed(tmp_path: Path) -> Signed:
    """Return a repository with one ORDINANTIA output and its signed receipt."""
    return build_signed(tmp_path)


def _accepted_block(signed: Signed, profile: bytes) -> dict[str, Any]:
    """Return the surfaces block of a receipt given the profile under accepting authority.

    Parameters
    ----------
    signed : Signed
        The repository, inventory and receipt.
    profile : bytes
        The ORDINANTIA profile supplied as evidence.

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
        generation=GenerationInputs(
            signed.inventory, None, (), (), ReceiptInputs(signed.receipt, profile=profile)
        ),
        receipt_authority=accepting_authority(),
    )
    loaded: dict[str, Any] = json.loads(json.dumps(block))
    return loaded


def test_a_fully_verified_receipt_is_accepted_and_covers_only_its_outputs(
    tmp_path: Path,
) -> None:
    """An accepted receipt moves its own outputs only; an export of another kind stays."""
    signed = build_signed(
        tmp_path, extra=({"path": "site/index.html", "kind": "external-page", "sha256": "9" * 64},)
    )
    block = _accepted_block(signed, json.dumps(PROFILE).encode())
    receipt = block["generated"]["receipt"]
    assert receipt["signature_problems"] == []
    assert receipt["reasons"] == []
    assert receipt["generator"] == "assessed"
    assert receipt["accepted"] is True
    coverage = block["generated"]["coverage"]
    assert coverage["receipt_covered"] == [{"path": OUTPUT}]
    assert coverage["unassessed"] == [{"path": "site/index.html"}]
    codes = {reason["code"]: reason["detail"] for reason in block["reasons"]}
    assert codes["surfaces-output-unassessed"] == "1 paths"
    assert "surfaces-receipt-not-accepted" not in codes
    assert "surfaces-receipt-pin-not-committed" in codes


def test_an_accepted_receipt_covering_every_export_clears_the_unassessed_reason(
    tmp_path: Path,
) -> None:
    """With nothing left unassessed, the coverage reason goes too."""
    block = _accepted_block(build_signed(tmp_path), json.dumps(PROFILE).encode())
    assert block["generated"]["coverage"]["unassessed"] == []
    assert "surfaces-output-unassessed" not in {r["code"] for r in block["reasons"]}


def test_a_profile_mismatch_keeps_the_receipt_unaccepted(tmp_path: Path) -> None:
    """A well-formed profile that is not the lock is a mismatch refusal, not a crash."""
    signed = build_signed(tmp_path)
    block = _accepted_block(signed, json.dumps({**PROFILE, "extra": 1}).encode())
    receipt = block["generated"]["receipt"]
    assert receipt["accepted"] is False
    assert [r["code"] for r in receipt["reasons"]] == ["receipt-input-mismatch"]
    assert "receipt_covered" not in block["generated"]["coverage"]


def test_a_malformed_profile_refuses_the_audit(tmp_path: Path) -> None:
    """A profile that is not a strict I-JSON object refuses the run (O4)."""
    with pytest.raises(GenerationRecordError, match="must be an object"):
        _accepted_block(build_signed(tmp_path), b"[]")


def test_the_command_reads_the_profile_and_public_inventory_with_their_pins(
    tmp_path: Path, signed: Signed, capsys: pytest.CaptureFixture[str]
) -> None:
    """Evidence needs its receipt, a pin needs its document, and a right pin is admitted."""
    profile = json.dumps(PROFILE).encode()
    names = canonical_json_bytes(["example"])
    (tmp_path / "profile.json").write_bytes(profile)
    (tmp_path / "names.json").write_bytes(names)
    receipt = ("--ordinantia-receipt", str(tmp_path / "receipt.json"))
    evidence = (
        "--ordinantia-profile",
        str(tmp_path / "profile.json"),
        "--ordinantia-profile-sha256",
        hashlib.sha256(profile).hexdigest(),
        "--public-inventory",
        str(tmp_path / "names.json"),
        "--public-inventory-sha256",
        hashlib.sha256(names).hexdigest(),
    )
    assert main(audit_command(tmp_path, signed, *evidence, "--dry-run")) == 2
    assert "need --ordinantia-receipt" in capsys.readouterr().err
    for flag in ("--ordinantia-profile-sha256", "--public-inventory-sha256"):
        assert main(audit_command(tmp_path, signed, *receipt, flag, "0" * 64, "--dry-run")) == 2
        assert f"{flag} names no {flag.removesuffix('-sha256')}" in capsys.readouterr().err
    out = tmp_path / "evidence.json"
    command = audit_command(tmp_path, signed, *receipt, *evidence, "--dry-run", "--out", str(out))
    assert main(command) == 0
    report = json.loads(out.read_text(encoding="utf-8"))["surfaces"]["generated"]["receipt"]
    lock = next(i for i in report["inputs"] if i["member"] == "effective_profile_lock_sha256")
    assert lock["verdict"] == "verified"
    assert report["generator"] == "unassessed"
    assert report["accepted"] is False


def _evaluate(
    signed: Signed, authority: ReceiptAuthority, supplied: ReceiptInputs
) -> dict[str, Any]:
    """Return the receipt report of one evaluation, as JSON would carry it.

    Parameters
    ----------
    signed : Signed
        The repository and inventory.
    authority : ReceiptAuthority
        The authority.
    supplied : ReceiptInputs
        The receipt and its evidence.

    Returns
    -------
    dict[str, Any]
        The report.
    """
    evaluation = evaluate_receipt(
        GenerationInputs(signed.inventory, None, (), (), supplied),
        signed.tree,
        repository="example",
        inventory=parse_surface_inventory(signed.inventory),
        authority=authority,
    )
    loaded: dict[str, Any] = json.loads(json.dumps(evaluation.report))
    return loaded


def test_an_unassessed_generator_or_a_signature_problem_alone_blocks_acceptance(
    tmp_path: Path,
) -> None:
    """Each acceptance condition is needed on its own."""
    signed = build_signed(tmp_path)
    profile = json.dumps(PROFILE).encode()
    accepting = accepting_authority()
    unreviewed = ReceiptAuthority(
        accepting.policy,
        accepting.reviewers,
        accepting.audited_at,
        frozenset(),
        signers=accepting.signers,
    )
    report = _evaluate(signed, unreviewed, ReceiptInputs(signed.receipt, profile=profile))
    assert (report["signature_problems"], report["reasons"]) == ([], [])
    assert report["generator"] == "unassessed" and report["accepted"] is False
    unenrolled = ReceiptAuthority(
        accepting.policy,
        accepting.reviewers,
        accepting.audited_at,
        frozenset(),
        generators=accepting.generators,
    )
    report = _evaluate(signed, unenrolled, ReceiptInputs(signed.receipt, profile=profile))
    assert report["signature_problems"] == ["receipt-signer-unauthorised"]
    assert report["reasons"] == [] and report["generator"] == "assessed"
    assert report["accepted"] is False


def test_an_owner_name_profile_matching_the_subject_is_accepted(tmp_path: Path) -> None:
    """The profile may name the receipt's owner/name instead of the bare name."""
    named = {**PROFILE, "repository": "anulum/example"}
    signed = build_signed(tmp_path, profile=named)
    report = _evaluate(
        signed,
        accepting_authority(),
        ReceiptInputs(signed.receipt, profile=json.dumps(named).encode()),
    )
    assert report["accepted"] is True


def test_a_wrong_public_inventory_pin_refuses_the_evaluation(tmp_path: Path) -> None:
    """The public inventory's pin is held before anything is reported."""
    signed = build_signed(tmp_path)
    supplied = ReceiptInputs(
        signed.receipt, public_inventory=b"[]", public_inventory_sha256="0" * 64
    )
    with pytest.raises(
        GenerationRecordError, match="public inventory does not have its given pin"
    ):
        _evaluate(signed, accepting_authority(), supplied)


def test_the_audit_holds_decisions_against_its_own_owner_decisions(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Through the command, a decision digest verifies only when the owner decision is given."""
    decision = b"owner decision\n"
    digest = hashlib.sha256(decision).hexdigest()
    signed = build_signed(tmp_path, decisions=(digest,))
    (tmp_path / "decision.txt").write_bytes(decision)
    verdicts = {}
    for name, extra in (
        ("given", ("--owner-decision", str(tmp_path / "decision.txt"))),
        ("absent", ()),
    ):
        out = tmp_path / f"{name}.json"
        command = audit_command(
            tmp_path,
            signed,
            "--ordinantia-receipt",
            str(tmp_path / "receipt.json"),
            *extra,
            "--dry-run",
            "--out",
            str(out),
        )
        assert main(command) == 0, capsys.readouterr().err
        report = json.loads(out.read_text(encoding="utf-8"))["surfaces"]["generated"]["receipt"]
        verdicts[name] = next(
            i["verdict"] for i in report["inputs"] if i["member"] == "decision_digests"
        )
    assert verdicts == {"given": "verified", "absent": "mismatch"}


def test_each_evidence_document_alone_needs_a_receipt_and_its_pin_is_held(
    tmp_path: Path, signed: Signed, capsys: pytest.CaptureFixture[str]
) -> None:
    """A profile or a public inventory without a receipt, or a wrong profile pin, is refused."""
    (tmp_path / "profile.json").write_bytes(json.dumps(PROFILE).encode())
    (tmp_path / "names.json").write_bytes(b"[]")
    for extra in (
        ("--ordinantia-profile", str(tmp_path / "profile.json")),
        ("--public-inventory", str(tmp_path / "names.json")),
    ):
        assert main(audit_command(tmp_path, signed, *extra, "--dry-run")) == 2
        assert "need --ordinantia-receipt" in capsys.readouterr().err
    receipt = ("--ordinantia-receipt", str(tmp_path / "receipt.json"))
    wrong = (
        "--ordinantia-profile",
        str(tmp_path / "profile.json"),
        "--ordinantia-profile-sha256",
        "0" * 64,
    )
    assert main(audit_command(tmp_path, signed, *receipt, *wrong, "--dry-run")) == 2
    assert "ORDINANTIA profile does not have its given pin" in capsys.readouterr().err
