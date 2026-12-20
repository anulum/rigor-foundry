# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt report

"""Report a supplied ORDINANTIA regeneration receipt in the audit's generated surfaces.

The receipt is parsed in its frozen shape, its signature is authenticated against
the audit's review trust policy, its reviewer roster and the receipt signer roster
committed in RIGOR, its payload is held against the audited repository and the
supplied inventory, and each of its inputs is held against evidence the audit
holds. A receipt is accepted only when nothing refuses it, its generator is an
entry of RIGOR's reviewed list and every input is verified; only then do the
outputs it lists count as covered. The committed signer roster and generator list
are empty, so the audit accepts no receipt yet, and the receipt is diagnostic until
a receipt pin, a signer and a generator are committed in RIGOR.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from .standards_generation import GenerationInputs, SurfaceInventory
from .standards_receipt_checks import assess_receipt_payload, packaged_receipt_generators
from .standards_receipt_evidence import (
    check_public_inventory,
    input_verdicts,
    parse_ordinantia_profile,
)
from .standards_receipt_payload import parse_receipt_envelope, parse_receipt_payload
from .standards_receipt_signers import (
    ReceiptSignerRoster,
    packaged_receipt_signers,
    receipt_signature_problems,
)
from .standards_record_fields import GenerationRecordError
from .standards_reviewer_roster import ReviewerRoster
from .tier0_repository import CommittedTree
from .verification_policy import OfflineTrustPolicy


@dataclass(frozen=True)
class ReceiptAuthority:
    """What the audit holds to authenticate a receipt and to verify its inputs.

    Attributes
    ----------
    policy : OfflineTrustPolicy | None
        The review trust policy, when the audit has one.
    reviewers : ReviewerRoster | None
        The reviewer roster, whose keys never qualify as receipt signers.
    audited_at : datetime
        The audit's single instant.
    decision_digests : frozenset[str]
        The SHA-256 digests of the owner decision documents given to the audit run.
    signers : ReceiptSignerRoster | None, default=None
        The receipt signer roster; ``None`` means the one committed in RIGOR, which
        the audit always uses.
    generators : frozenset[tuple[str, str]] | None, default=None
        The reviewed generator pairs; ``None`` means the list committed in RIGOR,
        which the audit always uses.
    """

    policy: OfflineTrustPolicy | None
    reviewers: ReviewerRoster | None
    audited_at: datetime
    decision_digests: frozenset[str]
    signers: ReceiptSignerRoster | None = None
    generators: frozenset[tuple[str, str]] | None = None


@dataclass(frozen=True)
class ReceiptEvaluation:
    """The receipt part of the generated surfaces and what it adds to the audit.

    Attributes
    ----------
    report : dict[str, object] | None
        The receipt's report, or ``None`` when no receipt is supplied.
    reasons : tuple[dict[str, str], ...]
        The reasons the surfaces block is not complete because of the receipt.
    covered : tuple[str, ...]
        The output paths an accepted receipt covers; none otherwise.
    """

    report: dict[str, object] | None
    reasons: tuple[dict[str, str], ...]
    covered: tuple[str, ...]


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason.

    Parameters
    ----------
    code : str
        The reason code.
    detail : str
        What was found.

    Returns
    -------
    dict[str, str]
        The reason.
    """
    return {"code": code, "detail": detail}


def _count(number: int, noun: str) -> str:
    """Return a count with its noun in the matching number.

    Parameters
    ----------
    number : int
        The count.
    noun : str
        The singular noun.

    Returns
    -------
    str
        For example ``1 refusal`` or ``2 refusals``.
    """
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def evaluate_receipt(
    generation: GenerationInputs | None,
    tree: CommittedTree,
    *,
    repository: str,
    inventory: SurfaceInventory | None,
    authority: ReceiptAuthority | None,
) -> ReceiptEvaluation:
    """Return the receipt part of the generated surfaces, its reasons and its coverage.

    Parameters
    ----------
    generation : GenerationInputs | None
        The supplied generation inputs, which may hold a receipt and its evidence.
    tree : CommittedTree
        The audited repository at the audited commit.
    repository : str
        The audited repository's name.
    inventory : SurfaceInventory | None
        The parsed surface inventory, which a receipt needs.
    authority : ReceiptAuthority | None
        The audit's trust policy, reviewer roster, instant and owner decisions.

    Returns
    -------
    ReceiptEvaluation
        No report, reason or coverage when no receipt is supplied. Otherwise the
        receipt's digest, whether a pin was given, its signature problems, its
        refusals, the generator's assessment, the owner's status, every input's
        verdict and whether it is accepted, with the reasons the surfaces block is
        not complete and the outputs an accepted receipt covers.

    Raises
    ------
    GenerationRecordError
        When the receipt, profile or public inventory does not have its given pin,
        the profile is not a strict I-JSON object, or the receipt comes without a
        surface inventory or the audit's authority. A receipt that is not in the
        frozen shape is refused by its parser, whose ``ReceiptPayloadError``
        propagates.
    """
    supplied = None if generation is None else generation.receipt
    if supplied is None:
        return ReceiptEvaluation(None, (), ())
    data = supplied.receipt
    digest = hashlib.sha256(data).hexdigest()
    if supplied.receipt_sha256 not in (None, digest):
        raise GenerationRecordError("the ORDINANTIA receipt does not have its given pin")
    if inventory is None:
        raise GenerationRecordError("an ORDINANTIA receipt needs a surface inventory")
    if authority is None:
        raise GenerationRecordError("an ORDINANTIA receipt needs the audit's authority")
    payload, signature = parse_receipt_envelope(data)
    parsed = parse_receipt_payload(payload)
    profile = (
        None
        if supplied.profile is None
        else parse_ordinantia_profile(
            supplied.profile,
            supplied.profile_sha256,
            repository=repository,
            subject_repository=parsed.subject.repository,
        )
    )
    public_inventory = (
        None
        if supplied.public_inventory is None
        else check_public_inventory(supplied.public_inventory, supplied.public_inventory_sha256)
    )
    problems = receipt_signature_problems(
        payload,
        signature,
        policy=authority.policy,
        roster=packaged_receipt_signers() if authority.signers is None else authority.signers,
        reviewers=authority.reviewers,
        captured_at=parsed.captured_at,
        audited_at=authority.audited_at,
    )
    reviewed = authority.generators
    assessment = assess_receipt_payload(
        parsed,
        tree,
        repository=repository,
        inventory=inventory,
        generators=packaged_receipt_generators() if reviewed is None else reviewed,
    )
    verdicts = input_verdicts(
        parsed,
        tree,
        profile=profile,
        public_inventory=public_inventory,
        decisions=authority.decision_digests,
    )
    refusals = list(assessment.reasons)
    refusals += [
        _reason("receipt-input-mismatch", f"{item['path']}: {item['member']}: {item['detail']}")
        for item in verdicts
        if item["verdict"] == "mismatch"
    ]
    unverified = sum(item["verdict"] == "unverified" for item in verdicts)
    if unverified:
        refusals.append(
            _reason(
                "receipt-inputs-unverified",
                f"{_count(unverified, 'input')} not held against independent evidence",
            )
        )
    accepted = not problems and not refusals and assessment.generator == "assessed"
    report: dict[str, object] = {
        "sha256": digest,
        "pinned": supplied.receipt_sha256 is not None,
        "signature_problems": problems,
        "reasons": refusals,
        "generator": assessment.generator,
        "owner": assessment.owner,
        "inputs": verdicts,
        "accepted": accepted,
    }
    reasons = [
        _reason(
            "surfaces-receipt-pin-not-committed", "RIGOR commits no ORDINANTIA receipt pin yet"
        )
    ]
    if not accepted:
        reasons.append(
            _reason(
                "surfaces-receipt-not-accepted",
                f"the ORDINANTIA receipt has {_count(len(problems), 'signature problem')} and "
                f"{_count(len(refusals), 'refusal')}",
            )
        )
    covered = tuple(item.path for item in parsed.invocations) if accepted else ()
    return ReceiptEvaluation(report, tuple(reasons), covered)
