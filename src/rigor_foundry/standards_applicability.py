# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — whether a standard's control applies to a repository
"""Decide whether one StandardPack control applies to one repository.

The decision combines the standard's class and scope domain from the pinned
registry, the control's ``default_applicable`` flag and condition, and the
repository's profile. A fact the decision needs and the profile does not give
makes the answer ``unknown``: an unknown scope is never read as "does not apply".
For the same reason a profile may state only scope domains and a kind that the
registry has: a misspelt one would leave out the rules that it was meant to bring in.
"""

from __future__ import annotations

from collections.abc import Mapping, Set
from dataclasses import dataclass
from enum import Enum
from typing import Final

from .condition_language import ConditionExpression
from .standard_pack import ControlDefinition
from .standards_registry import RegistryScope

REPOSITORY_PROFILE_SCHEMA: Final = "rigor.standards.repository-profile.v1"
REPOSITORY_PROFILE_V2_SCHEMA: Final = "rigor.standards.repository-profile.v2"
"""The first version and the optional field ``kind``."""

_PROFILE_FIELDS: Final = frozenset(
    {
        "schema_version",
        "repository",
        "scope_domains",
        "deployable_and_sellable",
        "include_watch",
        "domain",
    }
)
_FIELDS_BY_SCHEMA: Final = {
    REPOSITORY_PROFILE_SCHEMA: _PROFILE_FIELDS,
    REPOSITORY_PROFILE_V2_SCHEMA: _PROFILE_FIELDS | {"kind"},
}


class Applicability(Enum):
    """Whether a control applies to the audited repository."""

    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not-applicable"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class RepositoryProfile:
    """The repository facts applicability reads; ``None`` where the profile is silent."""

    repository: str
    scope_domains: tuple[str, ...] | None
    deployable_and_sellable: bool | None
    include_watch: bool | None
    domain: str | None
    kind: str | None = None


def _known_names(names: Set[str], what: str) -> Set[str]:
    """Return the names of the registry, refusing a text: ``in`` would accept a part of it."""
    if not isinstance(names, Set):
        raise ValueError(f"the {what} of the registry must be a set of names")
    return names


def _plain_name(document: Mapping[str, object], field: str) -> str | None:
    """Return the name in a field, or ``None`` when the document leaves it open."""
    name = document.get(field)
    if name is None:
        return None
    if not isinstance(name, str) or not name.isprintable() or not name or name != name.strip():
        raise ValueError(f"{field} must be a printable name without spaces around it")
    return name


def _stated_domains(document: Mapping[str, object], known: Set[str]) -> tuple[str, ...] | None:
    """Return the scope domains of a profile, refusing one that the registry does not have."""
    stated = document.get("scope_domains")
    if stated is None:
        return None
    if not isinstance(stated, list) or not all(isinstance(item, str) for item in stated):
        raise ValueError("scope_domains must be a list of names")
    others = sorted({item for item in stated if item not in known})
    if others:
        raise ValueError(
            f"scope_domains names {others}, and the registry has only {sorted(known)}"
        )
    if len(set(stated)) != len(stated):
        raise ValueError("scope_domains names a domain twice")
    return tuple(stated)


def _stated_kind(document: Mapping[str, object], kinds: Set[str]) -> str | None:
    """Return the kind that a profile states, refusing one that the registry does not name."""
    if "kind" not in document:
        return None
    kind = document["kind"]
    if not isinstance(kind, str) or kind not in kinds:
        raise ValueError(f"kind must be one that the registry names: {sorted(kinds)}")
    return kind


def _known_document(document: object) -> dict[str, object]:
    """Return the document when it has a known schema and only the fields of that schema."""
    schema = document.get("schema_version") if isinstance(document, dict) else None
    if (
        not isinstance(document, dict)
        or not isinstance(schema, str)
        or schema not in _FIELDS_BY_SCHEMA
    ):
        raise ValueError(f"the repository profile must be {' or '.join(_FIELDS_BY_SCHEMA)}")
    unknown = sorted(set(document) - _FIELDS_BY_SCHEMA[schema])
    if unknown:
        raise ValueError(f"the repository profile has unknown fields {unknown}")
    return document


def _flag(document: Mapping[str, object], field: str) -> bool | None:
    """Return a true/false field, or ``None`` when the document leaves it open."""
    value = document.get(field)
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"{field} must be true or false")
    return value


def stated_sale_trigger(document: object, repository: str) -> bool | None:
    """Return whether a repository profile calls the software deployable and sellable.

    An audit without a standards registry reads this one fact. It cannot check the kind and
    the scope domains, whose names only a registry has, and says nothing about them.

    Parameters
    ----------
    document : object
        The parsed JSON document of schema ``v1`` or ``v2``.
    repository : str
        The repository that the audit is about.

    Returns
    -------
    bool | None
        The field ``deployable_and_sellable``; ``None`` when the profile leaves it open.

    Raises
    ------
    ValueError
        When the document has another schema, names an unknown field, is for another
        repository, or gives the field the wrong type.
    """
    known = _known_document(document)
    named = _plain_name(known, "repository")
    if named != repository:
        raise ValueError(
            f"the repository profile is for {named or 'no repository'}, not {repository}"
        )
    return _flag(known, "deployable_and_sellable")


def parse_repository_profile(
    document: object, *, kinds: Set[str] = frozenset(), domains: Set[str] = frozenset()
) -> RepositoryProfile:
    """Return the profile that a document of schema ``v1`` or ``v2`` states.

    Parameters
    ----------
    document : object
        The parsed JSON document.
    kinds : Set[str], default=frozenset()
        The kinds that the pinned registry names, from ``repository_kinds``. A ``v2``
        document may state one of them; without them it can state none.
    domains : Set[str], default=frozenset()
        The scope domains of the pinned registry, from ``scope_domains``. The document may
        state each of them once; without them it can state none.

    Returns
    -------
    RepositoryProfile
        Its facts; a field the document leaves out stays ``None``.

    Raises
    ------
    ValueError
        When the document has another schema, names an unknown field, gives a field the
        wrong type, states a kind that is not one of ``kinds`` or a scope domain that is
        not one of ``domains``, or states a scope domain twice, or when ``kinds`` or
        ``domains`` is no set.
    """
    known = _known_document(document)
    repository = _plain_name(known, "repository")
    if repository is None:
        raise ValueError("the repository profile names no repository")
    sellable, watch = _flag(known, "deployable_and_sellable"), _flag(known, "include_watch")
    return RepositoryProfile(
        repository=repository,
        scope_domains=_stated_domains(known, _known_names(domains, "scope domains")),
        deployable_and_sellable=sellable,
        include_watch=watch,
        domain=_plain_name(known, "domain"),
        kind=_stated_kind(known, _known_names(kinds, "kinds")),
    )


def _references(expression: ConditionExpression) -> tuple[str, ...]:
    """Return every fact reference a condition reads, in tree order."""
    own = (expression.reference,) if expression.reference else ()
    return own + tuple(ref for child in expression.children for ref in _references(child))


def _present(context: Mapping[str, object], reference: str) -> bool:
    """Return whether a dotted reference resolves in the context."""
    cursor: object = context
    for segment in reference.split("."):
        if not isinstance(cursor, Mapping) or segment not in cursor:
            return False
        cursor = cursor[segment]
    return True


def _in_scope(
    scope: RegistryScope, control: ControlDefinition, profile: RepositoryProfile
) -> tuple[Applicability, str] | None:
    """Apply the class and scope-domain rules; ``None`` when the control is in scope."""
    if profile.scope_domains is None:
        return Applicability.UNKNOWN, "the repository profile gives no scope_domains"
    active = set(profile.scope_domains) | {"general"}
    gates = {
        "WATCH": ("include_watch", profile.include_watch),
        "WHEN": ("deployable_and_sellable", profile.deployable_and_sellable),
    }
    if scope.standard_class in gates:
        field, flag = gates[scope.standard_class]
        if flag is None:
            return Applicability.UNKNOWN, f"the repository profile does not state {field}"
        if not flag:
            return (
                Applicability.NOT_APPLICABLE,
                f"{scope.standard_class} standard and {field} is false",
            )
    domains = (
        active
        if scope.standard_class in gates or control.default_applicable
        else set(profile.scope_domains)
    )
    if scope.scope_domain not in domains:
        return (
            Applicability.NOT_APPLICABLE,
            f"scope domain {scope.scope_domain!r} is outside the profile",
        )
    return None


def control_applicability(
    scope: RegistryScope,
    control: ControlDefinition,
    profile: RepositoryProfile | None,
    kind: str = "",
) -> tuple[Applicability, str]:
    """Return whether one control applies to the repository, and why.

    Parameters
    ----------
    scope : RegistryScope
        The standard's class and scope domain from the pinned registry.
    control : ControlDefinition
        The control as the admitted pack defines it.
    profile : RepositoryProfile | None
        The repository's profile, or ``None`` when none was supplied.
    kind : str, default=""
        The place of the repository in the audit, such as ``flagship``. It decides
        nothing: what the repository is, a condition reads from the profile. The parameter
        stays for callers of the earlier form.

    Returns
    -------
    tuple[Applicability, str]
        The answer and the reason for it.
    """
    del kind
    if profile is None:
        return Applicability.UNKNOWN, "no repository profile was supplied"
    outside = _in_scope(scope, control, profile)
    if outside is not None:
        return outside
    if control.condition is None:
        return Applicability.APPLICABLE, "in scope, without a condition"
    facts = {
        "kind": profile.kind,
        "domain": profile.domain,
        "deployable_and_sellable": profile.deployable_and_sellable,
    }
    context = {"repo": {name: value for name, value in facts.items() if value is not None}}
    missing = sorted({ref for ref in _references(control.condition) if not _present(context, ref)})
    if missing:
        return (
            Applicability.UNKNOWN,
            f"the condition needs facts the profile does not give: {missing}",
        )
    if control.condition.evaluate(context):
        return Applicability.APPLICABLE, "in scope and its condition holds"
    return Applicability.NOT_APPLICABLE, "its condition does not hold"
