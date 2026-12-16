# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — admitting a StandardPack against the pinned registry
"""Admit or refuse one StandardPack before any of its controls is read.

A pack is admitted only when every one of these holds:

- it parses as a StandardPack, whose own checks bind the control and contract
  digests, the payload digest and the pack digest;
- its ``source_digest`` and its exact controls are the ones recomputed from the
  pinned registry;
- its licence is the baseline licence, or names an owner decision whose sealed
  record was supplied;
- it is not a dry-run pack, unless the audit itself is a dry run: a SemVer
  prerelease version or a dry-run source URI marks one;
- its signature verifies against the supplied trust store.

A verified signature shows integrity only. Authority to sign packs needs an
explicit binding that the delegation authority has not issued, so admission
never makes a control pass on its own.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from .standard_pack import StandardPack
from .standards_registry import RegistryPack
from .trust import VerificationTrustStore

BASELINE_LICENCE: Final = "AGPL-3.0-or-later"
DRY_RUN_SOURCE_PREFIX: Final = "urn:anulum:ordinantia:dry-run:"
_DECISION_LICENCE: Final = re.compile(r"^.+ \(Decision record: sha256:([0-9a-f]{64})\)$")


@dataclass(frozen=True)
class PackAdmission:
    """The outcome of admitting one supplied pack."""

    pack_id: str
    pack: StandardPack | None
    dry_run_pack: bool
    signature_verified: bool
    refusals: tuple[str, ...]

    @property
    def admitted(self) -> bool:
        """Return whether the pack parsed and nothing refused it."""
        return self.pack is not None and not self.refusals

    def to_dict(self) -> dict[str, object]:
        """Return the admission as it appears in ``rigor.standards.v1``."""
        return {
            "pack_id": self.pack_id,
            "supplied": True,
            "version": None if self.pack is None else self.pack.version,
            "source_digest": None if self.pack is None else self.pack.source_digest,
            "pack_digest": None if self.pack is None else self.pack.pack_digest,
            "dry_run_pack": self.dry_run_pack,
            "signature_verified": self.signature_verified,
            "admitted": self.admitted,
            "refusals": list(self.refusals),
        }


def _licence_refusal(licence: str, decision_digests: frozenset[str]) -> str | None:
    """Return why a pack licence is refused, or ``None`` when it is admitted."""
    if licence == BASELINE_LICENCE:
        return None
    match = _DECISION_LICENCE.fullmatch(licence)
    if match is None:
        return f"the licence {licence!r} is neither the baseline nor backed by an owner decision"
    if match.group(1) not in decision_digests:
        return f"the licence cites owner decision sha256:{match.group(1)}, which was not supplied"
    return None


def _control_refusals(pack: StandardPack, expected: RegistryPack) -> list[str]:
    """Return why the pack's controls differ from the recomputed ones."""
    actual = {control.control_id: control.to_dict() for control in pack.controls}
    wanted = {str(control["control_id"]): control for control in expected.controls}
    refusals = [f"the pack lacks control {name}" for name in sorted(set(wanted) - set(actual))]
    refusals += [f"the pack adds control {name}" for name in sorted(set(actual) - set(wanted))]
    refusals += [
        f"control {name} differs from the pinned registry"
        for name in sorted(set(actual) & set(wanted))
        if actual[name] != wanted[name]
    ]
    return refusals


def admit_pack(
    document: object,
    *,
    registry: Mapping[str, RegistryPack],
    trust_store: VerificationTrustStore | None,
    decision_digests: frozenset[str],
    dry_run: bool,
) -> PackAdmission:
    """Admit or refuse one supplied StandardPack document.

    Parameters
    ----------
    document : object
        The parsed pack document.
    registry : Mapping[str, RegistryPack]
        What each pack must contain, recomputed from the pinned registry.
    trust_store : VerificationTrustStore | None
        The keys the signature must verify against; ``None`` refuses the pack.
    decision_digests : frozenset[str]
        SHA-256 digests of the supplied sealed owner decision records.
    dry_run : bool
        Whether the audit is a dry run, the only case in which a dry-run pack is admitted.

    Returns
    -------
    PackAdmission
        The pack, when it parsed, and every reason it was refused.
    """
    try:
        pack = StandardPack.from_dict(document)
    except ValueError as error:
        raw_id = document.get("pack_id") if isinstance(document, dict) else None
        return PackAdmission(
            pack_id=raw_id if isinstance(raw_id, str) and raw_id else "?",
            pack=None,
            dry_run_pack=False,
            signature_verified=False,
            refusals=(f"the pack does not parse: {error}",),
        )
    refusals: list[str] = []
    expected = registry.get(pack.pack_id)
    if expected is None:
        refusals.append(f"the pinned registry has no pack {pack.pack_id}")
    else:
        if pack.source_digest != expected.source_digest:
            refusals.append("the source digest differs from the one the pinned registry gives")
        refusals += _control_refusals(pack, expected)
    licence_refusal = _licence_refusal(pack.licence, decision_digests)
    if licence_refusal is not None:
        refusals.append(licence_refusal)
    prerelease = "-" in pack.version.split("+", 1)[0]
    dry_run_pack = prerelease or pack.source_uri.startswith(DRY_RUN_SOURCE_PREFIX)
    if dry_run_pack and not dry_run:
        refusals.append("a prerelease or dry-run pack is refused outside a dry-run audit")
    verified = trust_store is not None and trust_store.verify(
        key_id=pack.signature.key_id,
        algorithm=pack.signature.algorithm,
        signature_domain=pack.signature.signature_domain,
        payload_digest=pack.signature.payload_digest,
        signature_hex=pack.signature.signature_hex,
    )
    if trust_store is None:
        refusals.append("no trust store was supplied, so the signature is unverified")
    elif not verified:
        refusals.append("the signature does not verify against the supplied trust store")
    return PackAdmission(
        pack_id=pack.pack_id,
        pack=pack,
        dry_run_pack=dry_run_pack,
        signature_verified=verified,
        refusals=tuple(refusals),
    )
