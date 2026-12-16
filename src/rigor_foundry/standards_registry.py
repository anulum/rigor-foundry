# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the pinned standards registry behind the StandardPacks
"""Recompute what each StandardPack must contain from the pinned standards registry.

RIGOR does not take a pack's ``source_digest`` or controls on trust. It reads the
standards registry the packs are compiled from, pinned by its SHA-256, and
recomputes for every pack the source digest and the exact controls. The
canonical form is the one the packs are built with: the registry entries of one
pack, sorted by ``standard_id``, under the RIGOR canonical JSON digest; each
control prefixed ``<pack_id>/<standard_id>`` with its evidence and remediation
contracts and their digests.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .audit_primitives import canonical_digest
from .condition_language import ConditionExpression
from .jcs import load_json_document
from .standard_pack import PACK_COMPONENT_SCHEMA_VERSION

PINNED_REGISTRY_SHA256: Final = "06de8154dda801312c809cdcc33d86a50bdf37958e581adff6dbb91fbc5fb257"
"""SHA-256 of the registry ORDINANTIA ``38a436ae`` compiles its four packs from."""

STANDARD_CLASSES: Final = frozenset({"NOW", "ADOPT", "WHEN", "WATCH"})


class StandardsRegistryError(ValueError):
    """Raised when the registry is not the pinned one or does not hold its invariants."""


@dataclass(frozen=True)
class RegistryScope:
    """Where one standard applies: its class and its scope domain."""

    standard_class: str
    scope_domain: str


@dataclass(frozen=True)
class RegistryPack:
    """What one pack compiled from the registry must contain."""

    pack_id: str
    source_digest: str
    controls: tuple[dict[str, object], ...]
    scopes: tuple[tuple[str, RegistryScope], ...]

    def control_ids(self) -> tuple[str, ...]:
        """Return the pack's control identifiers in registry order."""
        return tuple(cast(str, control["control_id"]) for control in self.controls)

    def scope(self, control_id: str) -> RegistryScope:
        """Return the scope of one of the pack's controls."""
        return dict(self.scopes)[control_id]


def _text(entry: Mapping[str, object], field: str, standard_id: str) -> str:
    """Return one non-empty string field of a registry entry, or refuse."""
    value = entry.get(field)
    if not isinstance(value, str) or not value:
        raise StandardsRegistryError(f"standard {standard_id!r} lacks a {field}")
    return value


def _contract(
    entry: Mapping[str, object], section: str, fields: tuple[str, ...], standard_id: str
) -> dict[str, object]:
    """Return one integrity-bound contract mapping in the canonical pack form."""
    raw = entry.get(section)
    if not isinstance(raw, Mapping) or set(raw) != set(fields):
        raise StandardsRegistryError(
            f"standard {standard_id!r} {section} must hold exactly {sorted(fields)}"
        )
    body: dict[str, object] = {"schema_version": PACK_COMPONENT_SCHEMA_VERSION}
    for field in fields:
        body[field] = raw[field]
    return {**body, "contract_digest": canonical_digest(body)}


_EVIDENCE_FIELDS: Final = (
    "contract_id",
    "required_adapters",
    "evidence_types",
    "freshness_seconds",
    "minimum_independent_reviewers",
)
_REMEDIATION_FIELDS: Final = (
    "dependencies",
    "procedure_ids",
    "acceptance_gates",
    "reopen_triggers",
    "independent_verifier_required",
)


def expected_control(pack_id: str, entry: Mapping[str, object]) -> dict[str, object]:
    """Return the control a pack must carry for one registry entry.

    Parameters
    ----------
    pack_id : str
        The pack the entry belongs to.
    entry : Mapping[str, object]
        One registry entry.

    Returns
    -------
    dict[str, object]
        The control mapping with its ``control_digest``.

    Raises
    ------
    StandardsRegistryError
        When the entry lacks a field the control needs or carries a malformed one.
    """
    standard_id = _text(entry, "standard_id", "?")
    raw_condition = entry.get("condition")
    try:
        condition = (
            None
            if raw_condition is None
            else ConditionExpression.from_dict(raw_condition).to_dict()
        )
    except ValueError as error:
        raise StandardsRegistryError(f"standard {standard_id!r} condition: {error}") from error
    mode = entry.get("mode", "require")
    default_applicable = entry.get("default_applicable", True)
    if not isinstance(default_applicable, bool):
        raise StandardsRegistryError(f"standard {standard_id!r} default_applicable is not boolean")
    fields: dict[str, object] = {
        "schema_version": PACK_COMPONENT_SCHEMA_VERSION,
        "control_id": f"{pack_id}/{standard_id}",
        "version": _text(entry, "semver", standard_id),
        "title": _text(entry, "title", standard_id),
        "domain": _text(entry, "audit_domain", standard_id),
        "severity": _text(entry, "severity", standard_id),
        "target_level": _text(entry, "target_level", standard_id),
        "mode": mode,
        "default_applicable": default_applicable,
        "condition": condition,
        "evidence": _contract(entry, "evidence", _EVIDENCE_FIELDS, standard_id),
        "remediation": _contract(entry, "remediation", _REMEDIATION_FIELDS, standard_id),
    }
    return {**fields, "control_digest": canonical_digest(fields)}


def parse_registry(
    data: bytes, *, expected_sha256: str = PINNED_REGISTRY_SHA256
) -> dict[str, RegistryPack]:
    """Return what every pack must contain, from the pinned registry bytes.

    Parameters
    ----------
    data : bytes
        The registry document exactly as read.
    expected_sha256 : str
        The SHA-256 the bytes must have; the pinned registry by default.

    Returns
    -------
    dict[str, RegistryPack]
        One entry per pack identifier.

    Raises
    ------
    StandardsRegistryError
        When the bytes are not the pinned registry, or an entry is malformed or repeated.
    """
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise StandardsRegistryError(
            f"the registry has SHA-256 {actual}, not the pinned {expected_sha256}"
        )
    try:
        document = load_json_document(data, label="standards registry")
    except ValueError as error:
        raise StandardsRegistryError(str(error)) from error
    entries = document.get("standards") if isinstance(document, dict) else None
    if not isinstance(entries, list) or not entries:
        raise StandardsRegistryError("the registry holds no standards list")
    grouped: dict[str, list[Mapping[str, object]]] = {}
    seen: set[str] = set()
    for raw in entries:
        if not isinstance(raw, dict):
            raise StandardsRegistryError("a registry entry is not an object")
        entry = cast(Mapping[str, object], raw)
        standard_id = _text(entry, "standard_id", "?")
        if standard_id in seen:
            raise StandardsRegistryError(f"standard {standard_id!r} appears twice")
        seen.add(standard_id)
        if entry.get("class") not in STANDARD_CLASSES:
            raise StandardsRegistryError(f"standard {standard_id!r} has an unknown class")
        _text(entry, "scope_domain", standard_id)
        grouped.setdefault(_text(entry, "pack_id", standard_id), []).append(entry)
    packs: dict[str, RegistryPack] = {}
    for pack_id in sorted(grouped):
        ordered = sorted(grouped[pack_id], key=lambda item: cast(str, item["standard_id"]))
        controls = tuple(expected_control(pack_id, entry) for entry in ordered)
        scopes = tuple(
            (
                cast(str, control["control_id"]),
                RegistryScope(cast(str, entry["class"]), cast(str, entry["scope_domain"])),
            )
            for control, entry in zip(controls, ordered, strict=True)
        )
        packs[pack_id] = RegistryPack(
            pack_id=pack_id,
            source_digest=canonical_digest(ordered),
            controls=controls,
            scopes=scopes,
        )
    return packs
