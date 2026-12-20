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
committed in RIGOR, and its payload is held against the audited repository and the
supplied inventory. No input is yet held against independent evidence, so no
receipt is accepted, and every ``ordinantia-export`` output stays unassessed. The
receipt is diagnostic until a receipt pin, a signer and a generator are committed in
RIGOR.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime

from .standards_generation import GenerationInputs, SurfaceInventory
from .standards_receipt_checks import assess_receipt_payload, packaged_receipt_generators
from .standards_receipt_payload import parse_receipt_envelope, parse_receipt_payload
from .standards_receipt_signers import packaged_receipt_signers, receipt_signature_problems
from .standards_record_fields import GenerationRecordError
from .standards_reviewer_roster import ReviewerRoster
from .tier0_repository import CommittedTree
from .verification_policy import OfflineTrustPolicy


@dataclass(frozen=True)
class ReceiptAuthority:
    """What the audit holds to authenticate a receipt's signer.

    Attributes
    ----------
    policy : OfflineTrustPolicy | None
        The review trust policy, when the audit has one.
    reviewers : ReviewerRoster | None
        The reviewer roster, whose keys never qualify as receipt signers.
    audited_at : datetime
        The audit's single instant.
    """

    policy: OfflineTrustPolicy | None
    reviewers: ReviewerRoster | None
    audited_at: datetime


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


def evaluate_receipt(
    generation: GenerationInputs | None,
    tree: CommittedTree,
    *,
    repository: str,
    inventory: SurfaceInventory | None,
    authority: ReceiptAuthority | None,
) -> tuple[dict[str, object] | None, list[dict[str, str]]]:
    """Return the receipt part of the generated surfaces, and the reasons it adds.

    Parameters
    ----------
    generation : GenerationInputs | None
        The supplied generation inputs, which may hold a receipt and its pin.
    tree : CommittedTree
        The audited repository at the audited commit.
    repository : str
        The audited repository's name.
    inventory : SurfaceInventory | None
        The parsed surface inventory, which a receipt needs.
    authority : ReceiptAuthority | None
        The audit's trust policy, reviewer roster and instant.

    Returns
    -------
    tuple[dict[str, object] | None, list[dict[str, str]]]
        ``None`` and no reason when no receipt is supplied. Otherwise the receipt's
        digest, whether a pin was given, its signature problems, its refusals, the
        generator's assessment, the owner's status, its inputs' status and whether
        it is accepted, with the reasons the surfaces block is not complete.

    Raises
    ------
    GenerationRecordError
        When the receipt does not have its given pin, comes without a surface
        inventory, or comes without the audit's authority. A receipt that is not in
        the frozen shape is refused by its parser, whose ``ReceiptPayloadError``
        propagates.
    """
    if generation is None or generation.receipt is None:
        return None, []
    data = generation.receipt
    digest = hashlib.sha256(data).hexdigest()
    if generation.receipt_sha256 not in (None, digest):
        raise GenerationRecordError("the ORDINANTIA receipt does not have its given pin")
    if inventory is None:
        raise GenerationRecordError("an ORDINANTIA receipt needs a surface inventory")
    if authority is None:
        raise GenerationRecordError("an ORDINANTIA receipt needs the audit's authority")
    payload, signature = parse_receipt_envelope(data)
    parsed = parse_receipt_payload(payload)
    problems = receipt_signature_problems(
        payload,
        signature,
        policy=authority.policy,
        roster=packaged_receipt_signers(),
        reviewers=authority.reviewers,
        captured_at=parsed.captured_at,
        audited_at=authority.audited_at,
    )
    assessment = assess_receipt_payload(
        parsed,
        tree,
        repository=repository,
        inventory=inventory,
        generators=packaged_receipt_generators(),
    )
    refusals = [
        *assessment.reasons,
        _reason("receipt-inputs-unverified", "no input is held against independent evidence yet"),
    ]
    report: dict[str, object] = {
        "sha256": digest,
        "pinned": generation.receipt_sha256 is not None,
        "signature_problems": problems,
        "reasons": refusals,
        "generator": assessment.generator,
        "owner": assessment.owner,
        "inputs": "unverified",
        "accepted": False,
    }
    reasons = [
        _reason("surfaces-receipt-unpinned", "RIGOR pins no ORDINANTIA receipt yet"),
        _reason(
            "surfaces-receipt-not-accepted",
            f"the ORDINANTIA receipt has {len(problems)} signature problems and "
            f"{len(refusals)} refusals",
        ),
    ]
    return report, reasons
