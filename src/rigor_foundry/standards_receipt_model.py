# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt model

"""The parsed form of an ORDINANTIA regeneration receipt payload and its refusal.

``standards_receipt_payload`` builds these from a payload in the frozen shape of
PLAN_2026-12-20T133620Z; the receipt checks consume them without reparsing.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final

PAYLOAD_SCHEMA: Final = "rigor.standards.ordinantia-regeneration.v1"
MALFORMED: Final = "receipt-payload-malformed"
SELECTOR: Final = "receipt-selector-unsupported"


class ReceiptPayloadError(ValueError):
    """A receipt payload is not in the frozen shape.

    Parameters
    ----------
    message : str
        What is wrong, naming the member.
    code : str, default=MALFORMED
        The refusal code.

    Attributes
    ----------
    code : str
        ``receipt-payload-malformed``, or ``receipt-selector-unsupported`` for a
        locale outside the five or a selected output that is not its entry point's.
    """

    code: str

    def __init__(self, message: str, code: str = MALFORMED) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ReceiptSubject:
    """The audited repository a receipt speaks for.

    Attributes
    ----------
    repository : str
        The ``owner/name`` the producer states.
    audited_commit : str
        The audited commit.
    source_revision : str
        The revision the outputs were generated from.
    inventory_sha256 : str
        The digest of the surface inventory the receipt covers.
    """

    repository: str
    audited_commit: str
    source_revision: str
    inventory_sha256: str


@dataclass(frozen=True)
class ReceiptGenerator:
    """The ORDINANTIA build that produced the outputs.

    Attributes
    ----------
    version : str
        The producer's version label.
    revision : str
        The ORDINANTIA commit.
    closure_sha256 : str
        The recomputed digest of the module closure and the assets.
    """

    version: str
    revision: str
    closure_sha256: str


@dataclass(frozen=True)
class ReceiptInvocation:
    """One entry point's call and its output.

    Attributes
    ----------
    entry_point : str
        The ORDINANTIA entry point.
    path : str
        The output's repository path.
    sha256 : str
        The output's stated digest.
    inputs : Mapping[str, object]
        The entry point's exact, validated inputs.
    """

    entry_point: str
    path: str
    sha256: str
    inputs: Mapping[str, object]


@dataclass(frozen=True)
class ReceiptPayload:
    """A parsed receipt payload.

    Attributes
    ----------
    subject : ReceiptSubject
        The audited repository.
    generator : ReceiptGenerator
        The producing build.
    invocations : tuple[ReceiptInvocation, ...]
        The calls, sorted and unique by output path.
    captured_at : datetime
        The capture instant, in UTC.
    """

    subject: ReceiptSubject
    generator: ReceiptGenerator
    invocations: tuple[ReceiptInvocation, ...]
    captured_at: datetime


@dataclass(frozen=True)
class ReceiptInputs:
    """A supplied receipt and the evidence its inputs are held against, with given pins.

    Attributes
    ----------
    receipt : bytes
        The signed receipt.
    receipt_sha256 : str | None, default=None
        The pin given for the receipt.
    profile : bytes | None, default=None
        ORDINANTIA's repository profile, whose digest is the receipt's profile lock.
    profile_sha256 : str | None, default=None
        The pin given for the profile.
    public_inventory : bytes | None, default=None
        The P12 public repository inventory.
    public_inventory_sha256 : str | None, default=None
        The pin given for the public inventory.
    """

    receipt: bytes
    receipt_sha256: str | None = None
    profile: bytes | None = None
    profile_sha256: str | None = None
    public_inventory: bytes | None = None
    public_inventory_sha256: str | None = None

    def pins(self) -> list[tuple[str, str | None, str | None]]:
        """Return each supplied document's given pin with RIGOR's, which is none.

        Returns
        -------
        list[tuple[str, str | None, str | None]]
            The document's name, the pin given for it and RIGOR's pin.
        """
        pins: list[tuple[str, str | None, str | None]] = [
            ("the ORDINANTIA receipt", self.receipt_sha256, None)
        ]
        if self.profile is not None:
            pins.append(("the ORDINANTIA profile", self.profile_sha256, None))
        if self.public_inventory is not None:
            pins.append(("the public inventory", self.public_inventory_sha256, None))
        return pins
