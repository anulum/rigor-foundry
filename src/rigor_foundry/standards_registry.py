# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the pinned standards registry behind the StandardPacks
"""Recompute what each StandardPack must contain from the pinned standards registry.

RIGOR does not take a pack's ``source_digest`` or controls on trust. It reads the
standards registry the packs are compiled from, pinned by its SHA-256, and
recomputes for every pack the source digest and the exact controls. The
canonical form is the one the packs are built with: the registry entries of one
pack, sorted by their identifier, under the RIGOR canonical JSON digest; each
control prefixed ``<pack_id>/<identifier>`` with its evidence and remediation
contracts and their digests.

The registry holds two lists. A repository can claim a standard of the
``standards`` list. It cannot claim a practice of the ``practices`` list: the
checker rows that a practice names show whether it is followed.

Its object ``repository_kinds`` says what a repository can be, such as a website or a tool,
with one definition each. A condition may compare ``repo.kind`` only with a name that stands
there, and a repository profile may state no other.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .audit_primitives import canonical_digest
from .condition_language import ConditionExpression
from .jcs import load_json_document
from .standard_pack import PACK_COMPONENT_SCHEMA_VERSION

PINNED_REGISTRY_SHA256: Final = "68741b02a95ba024657966dd77b5ff73134bbbb4aa5638093ca25bc7b9a77048"
"""SHA-256 of the registry ORDINANTIA ``c90237d7`` compiles its five packs from."""

STANDARD_CLASSES: Final = frozenset({"NOW", "ADOPT", "WHEN", "WATCH"})
PRACTICE_CLASS: Final = "PRACTICE"
"""The class RIGOR gives a practice, which has none in the registry."""

KIND_REFERENCE: Final = "repo.kind"
"""The fact of a condition that asks what a repository is, such as a website."""

_KIND_NAME: Final = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")


class StandardsRegistryError(ValueError):
    """Raised when the registry is not the pinned one or does not hold its invariants."""


@dataclass(frozen=True)
class RegistryScope:
    """Where one standard or practice applies: its class and its scope domain."""

    standard_class: str
    scope_domain: str


@dataclass(frozen=True)
class RegistryPack:
    """What one pack compiled from the registry must contain."""

    pack_id: str
    source_digest: str
    controls: tuple[dict[str, object], ...]
    scopes: tuple[tuple[str, RegistryScope], ...]
    checker_rows: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def control_ids(self) -> tuple[str, ...]:
        """Return the pack's control identifiers in registry order."""
        return tuple(cast(str, control["control_id"]) for control in self.controls)

    def standard_control_ids(self) -> tuple[str, ...]:
        """Return the controls of the pack's standards, which a repository can claim."""
        practices = dict(self.checker_rows)
        return tuple(name for name in self.control_ids() if name not in practices)

    def scope(self, control_id: str) -> RegistryScope:
        """Return the scope of one of the pack's controls."""
        return dict(self.scopes)[control_id]


@dataclass(frozen=True)
class StandardsRegistry:
    """The registry: what each pack must contain, and what a repository can be."""

    packs: Mapping[str, RegistryPack]
    kinds: frozenset[str]


def _label(entry: Mapping[str, object]) -> str:
    """Return how a refusal names a registry entry."""
    if "practice_id" in entry:
        return f"practice {entry['practice_id']!r}"
    return f"standard {entry.get('standard_id')!r}"


def _text(entry: Mapping[str, object], field: str) -> str:
    """Return one non-empty string field of a registry entry, or refuse."""
    value = entry.get(field)
    if not isinstance(value, str) or not value:
        raise StandardsRegistryError(f"{_label(entry)} lacks a {field}")
    return value


def _identifier(entry: Mapping[str, object]) -> str:
    """Return the identifier of a standard or a practice."""
    return _text(entry, "practice_id" if "practice_id" in entry else "standard_id")


def _contract(
    entry: Mapping[str, object], section: str, fields: tuple[str, ...]
) -> dict[str, object]:
    """Return one integrity-bound contract mapping in the canonical pack form."""
    raw = entry.get(section)
    if not isinstance(raw, Mapping) or set(raw) != set(fields):
        raise StandardsRegistryError(
            f"{_label(entry)} {section} must hold exactly {sorted(fields)}"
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
    identifier = _identifier(entry)
    raw_condition = entry.get("condition")
    try:
        condition = (
            None
            if raw_condition is None
            else ConditionExpression.from_dict(raw_condition).to_dict()
        )
    except ValueError as error:
        raise StandardsRegistryError(f"{_label(entry)} condition: {error}") from error
    mode = entry.get("mode", "require")
    default_applicable = entry.get("default_applicable", True)
    if not isinstance(default_applicable, bool):
        raise StandardsRegistryError(f"{_label(entry)} default_applicable is not boolean")
    fields: dict[str, object] = {
        "schema_version": PACK_COMPONENT_SCHEMA_VERSION,
        "control_id": f"{pack_id}/{identifier}",
        "version": _text(entry, "semver"),
        "title": _text(entry, "title"),
        "domain": _text(entry, "audit_domain"),
        "severity": _text(entry, "severity"),
        "target_level": _text(entry, "target_level"),
        "mode": mode,
        "default_applicable": default_applicable,
        "condition": condition,
        "evidence": _contract(entry, "evidence", _EVIDENCE_FIELDS),
        "remediation": _contract(entry, "remediation", _REMEDIATION_FIELDS),
    }
    return {**fields, "control_digest": canonical_digest(fields)}


def _entries(document: object) -> list[Mapping[str, object]]:
    """Return the registry's standards and then its practices, each of its own kind."""
    lists = document if isinstance(document, dict) else {}
    standards, practices = lists.get("standards"), lists.get("practices", [])
    if not isinstance(standards, list) or not standards:
        raise StandardsRegistryError("the registry holds no standards list")
    if not isinstance(practices, list):
        raise StandardsRegistryError("the registry's practices are not a list")
    entries: list[Mapping[str, object]] = []
    for raw in [*standards, *practices]:
        if not isinstance(raw, dict):
            raise StandardsRegistryError("a registry entry is not an object")
        entries.append(cast(Mapping[str, object], raw))
    for position, entry in enumerate(entries):
        practice = position >= len(standards)
        if ("practice_id" in entry) is not practice or (practice and "standard_id" in entry):
            raise StandardsRegistryError(f"{_label(entry)} stands in the wrong list")
    return entries


def _scope(entry: Mapping[str, object]) -> RegistryScope:
    """Return where an entry applies, refusing a standard of an unknown class."""
    if "practice_id" in entry:
        return RegistryScope(PRACTICE_CLASS, _text(entry, "scope_domain"))
    standard_class = entry.get("class")
    if not isinstance(standard_class, str) or standard_class not in STANDARD_CLASSES:
        raise StandardsRegistryError(f"{_label(entry)} has an unknown class")
    return RegistryScope(standard_class, _text(entry, "scope_domain"))


def _checker_rows(entry: Mapping[str, object]) -> tuple[str, ...]:
    """Return the checker rows that a practice names, which may be none."""
    rows = entry.get("checker_rows")
    if not isinstance(rows, list) or not all(isinstance(row, str) and row for row in rows):
        raise StandardsRegistryError(f"{_label(entry)} lacks a list of checker rows")
    if len(set(rows)) != len(rows):
        raise StandardsRegistryError(f"{_label(entry)} names a checker row twice")
    return tuple(cast(list[str], rows))


def _declared_kinds(document: Mapping[str, object]) -> frozenset[str]:
    """Return the kinds of a repository that the registry declares, each with a definition."""
    declared = document.get("repository_kinds")
    if not isinstance(declared, dict) or not declared:
        raise StandardsRegistryError("the registry declares no repository_kinds")
    for name, definition in declared.items():
        if _KIND_NAME.fullmatch(name) is None:
            raise StandardsRegistryError(f"repository_kinds: {name!r} is no name of a kind")
        if (
            not isinstance(definition, str)
            or not definition.isprintable()
            or not definition
            or definition != definition.strip()
        ):
            raise StandardsRegistryError(f"repository_kinds: {name} has no printable definition")
    return frozenset(declared)


def parse_registry(
    data: bytes, *, expected_sha256: str = PINNED_REGISTRY_SHA256
) -> dict[str, RegistryPack]:
    """Return what every pack must contain, from the pinned registry bytes.

    Parameters
    ----------
    data : bytes
        The registry document exactly as read.
    expected_sha256 : str, default=PINNED_REGISTRY_SHA256
        The SHA-256 the bytes must have.

    Returns
    -------
    dict[str, RegistryPack]
        One entry per pack identifier.

    Notes
    -----
    A registry that ``read_registry`` refuses is refused here with the same error.
    """
    return dict(read_registry(data, expected_sha256=expected_sha256).packs)


def read_registry(
    data: bytes, *, expected_sha256: str = PINNED_REGISTRY_SHA256
) -> StandardsRegistry:
    """Return the packs and the kinds of a repository, from the pinned registry bytes.

    Parameters
    ----------
    data : bytes
        The registry document exactly as read.
    expected_sha256 : str, default=PINNED_REGISTRY_SHA256
        The SHA-256 the bytes must have.

    Returns
    -------
    StandardsRegistry
        One pack per pack identifier, and the names of the kinds.

    Raises
    ------
    StandardsRegistryError
        When the bytes are not the pinned registry, when an entry is malformed, repeated
        or in the wrong list, when a kind is declared badly or not at all, or when a
        condition compares the kind with a name that is not declared.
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
    grouped: dict[str, list[Mapping[str, object]]] = {}
    seen: set[str] = set()
    for entry in _entries(document):
        identifier = _identifier(entry)
        if identifier in seen:
            raise StandardsRegistryError(f"{_label(entry)} appears twice")
        seen.add(identifier)
        grouped.setdefault(_text(entry, "pack_id"), []).append(entry)
    packs: dict[str, RegistryPack] = {}
    for pack_id in sorted(grouped):
        ordered = sorted(grouped[pack_id], key=_identifier)
        names = [f"{pack_id}/{_identifier(entry)}" for entry in ordered]
        packs[pack_id] = RegistryPack(
            pack_id=pack_id,
            source_digest=canonical_digest(ordered),
            controls=tuple(expected_control(pack_id, entry) for entry in ordered),
            scopes=tuple(
                (name, _scope(entry)) for name, entry in zip(names, ordered, strict=True)
            ),
            checker_rows=tuple(
                (name, _checker_rows(entry))
                for name, entry in zip(names, ordered, strict=True)
                if "practice_id" in entry
            ),
        )
    kinds = _declared_kinds(cast(Mapping[str, object], document))
    _check_kinds(packs, kinds)
    return StandardsRegistry(packs=packs, kinds=kinds)


def scope_domains(packs: Mapping[str, RegistryPack]) -> frozenset[str]:
    """Return the scope domains that the standards and practices of a registry have.

    Parameters
    ----------
    packs : Mapping[str, RegistryPack]
        Every pack of the registry, as ``parse_registry`` returns them. Packs that an audit
        does not use count too.

    Returns
    -------
    frozenset[str]
        The names. A repository profile may state these and no other.
    """
    return frozenset(scope.scope_domain for pack in packs.values() for _, scope in pack.scopes)


def _named_kinds(expression: ConditionExpression, *, positive: bool = True) -> frozenset[str]:
    """Return the kinds that one condition names, refusing any other use of the kind.

    Parameters
    ----------
    expression : ConditionExpression
        The condition or a part of it.
    positive : bool, default=True
        Whether the part stands under an even number of negations.

    Returns
    -------
    frozenset[str]
        The names that the kind of a repository is compared with.

    Raises
    ------
    ValueError
        When the kind is compared in another way than by equality with a name, so that the
        registry leaves open which kinds there are.
    """
    if expression.children:
        kept = positive if expression.operator != "not" else not positive
        parts = (_named_kinds(child, positive=kept) for child in expression.children)
        return frozenset().union(*parts)
    asks = f"{expression.reference}.".startswith(f"{KIND_REFERENCE}.")
    if not asks or (expression.operator == "exists" and expression.reference == KIND_REFERENCE):
        return frozenset()
    value = expression.value
    named = isinstance(value, str) and value and value == value.strip()
    if expression.reference != KIND_REFERENCE or expression.operator != "eq" or not named:
        raise ValueError(f"{KIND_REFERENCE} can only be compared by eq with a name")
    if not positive:
        raise ValueError(f"{KIND_REFERENCE} cannot be compared under a negation")
    return frozenset({cast(str, value)})


def _check_kinds(packs: Mapping[str, RegistryPack], kinds: frozenset[str]) -> None:
    """Refuse a condition that compares the kind with a name that is not declared.

    A misspelt ``website`` in a condition would otherwise read as "the rule does not apply"
    for every website.
    """
    for pack in packs.values():
        for control in pack.controls:
            if control["condition"] is None:
                continue
            try:
                named = _named_kinds(ConditionExpression.from_dict(control["condition"]))
            except ValueError as error:
                raise StandardsRegistryError(f"{control['control_id']}: {error}") from error
            if not named <= kinds:
                raise StandardsRegistryError(
                    f"{control['control_id']}: repository_kinds does not declare "
                    f"{sorted(named - kinds)}"
                )
