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
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Final

from .condition_language import ConditionExpression
from .standard_pack import ControlDefinition
from .standards_registry import RegistryScope

REPOSITORY_PROFILE_SCHEMA: Final = "rigor.standards.repository-profile.v1"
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


def parse_repository_profile(document: object) -> RepositoryProfile:
    """Return the profile a ``rigor.standards.repository-profile.v1`` document states.

    Parameters
    ----------
    document : object
        The parsed JSON document.

    Returns
    -------
    RepositoryProfile
        Its facts; a field the document leaves out stays ``None``.

    Raises
    ------
    ValueError
        When the document is not that schema, names an unknown field, or gives a
        field the wrong type.
    """
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != REPOSITORY_PROFILE_SCHEMA
    ):
        raise ValueError(f"the repository profile must be {REPOSITORY_PROFILE_SCHEMA}")
    unknown = sorted(set(document) - _PROFILE_FIELDS)
    if unknown:
        raise ValueError(f"the repository profile has unknown fields {unknown}")
    repository = document.get("repository")
    if not isinstance(repository, str) or not repository:
        raise ValueError("the repository profile names no repository")
    domains = document.get("scope_domains")
    if domains is not None and (
        not isinstance(domains, list)
        or not all(isinstance(item, str) and item for item in domains)
    ):
        raise ValueError("scope_domains must be a list of names")
    flags: dict[str, bool | None] = {}
    for field in ("deployable_and_sellable", "include_watch"):
        value = document.get(field)
        if value is not None and not isinstance(value, bool):
            raise ValueError(f"{field} must be true or false")
        flags[field] = value
    domain = document.get("domain")
    if domain is not None and (not isinstance(domain, str) or not domain):
        raise ValueError("domain must be a name")
    return RepositoryProfile(
        repository=repository,
        scope_domains=None if domains is None else tuple(domains),
        deployable_and_sellable=flags["deployable_and_sellable"],
        include_watch=flags["include_watch"],
        domain=domain,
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
    scope: RegistryScope, control: ControlDefinition, profile: RepositoryProfile | None, kind: str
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
    kind : str
        The repository kind of the joined Tier 0 result.

    Returns
    -------
    tuple[Applicability, str]
        The answer and the reason for it.
    """
    if profile is None:
        return Applicability.UNKNOWN, "no repository profile was supplied"
    outside = _in_scope(scope, control, profile)
    if outside is not None:
        return outside
    if control.condition is None:
        return Applicability.APPLICABLE, "in scope, without a condition"
    facts = {
        "kind": kind,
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
