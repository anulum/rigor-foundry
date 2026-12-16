# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — control applicability tests
"""Decide applicability from class, scope, condition and profile, never reading unknown as "no"."""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from standards_support import profile, registry_bytes

from rigor_foundry.standard_pack import ControlDefinition
from rigor_foundry.standards_applicability import (
    Applicability,
    RepositoryProfile,
    control_applicability,
    parse_repository_profile,
)
from rigor_foundry.standards_registry import parse_registry

_DATA = registry_bytes()
_PACKS = parse_registry(_DATA, expected_sha256=hashlib.sha256(_DATA).hexdigest())


def _decide(
    control_id: str, profile_document: dict[str, Any] | None, kind: str = "flagship"
) -> tuple[Applicability, str]:
    """Decide one test-registry control for a profile document."""
    pack = _PACKS[control_id.split("/")[0]]
    raw = next(item for item in pack.controls if item["control_id"] == control_id)
    parsed = None if profile_document is None else parse_repository_profile(profile_document)
    return control_applicability(
        pack.scope(control_id), ControlDefinition.from_dict(raw), parsed, kind
    )


def test_a_complete_profile_states_every_fact() -> None:
    """Read every fact of a complete profile."""
    assert parse_repository_profile(profile()) == RepositoryProfile(
        repository="demo",
        scope_domains=("software-engineering",),
        deployable_and_sellable=True,
        include_watch=True,
        domain="software-engineering",
    )


def test_a_silent_profile_leaves_its_facts_unknown() -> None:
    """Leave each fact the profile does not state as None."""
    silent = parse_repository_profile(
        {"schema_version": "rigor.standards.repository-profile.v1", "repository": "demo"}
    )
    assert silent == RepositoryProfile("demo", None, None, None, None)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must be rigor.standards.repository-profile.v1"),
        (profile(schema_version="other"), "must be rigor.standards.repository-profile.v1"),
        (profile(extra=1), "unknown fields"),
        (profile(repository=""), "names no repository"),
        (profile(scope_domains="general"), "scope_domains must be a list"),
        (profile(scope_domains=[""]), "scope_domains must be a list"),
        (profile(include_watch="yes"), "include_watch must be true or false"),
        (profile(deployable_and_sellable=1), "deployable_and_sellable must be true or false"),
        (profile(domain=""), "domain must be a name"),
    ],
)
def test_malformed_profiles_are_refused(document: object, message: str) -> None:
    """Refuse a profile that is not the schema or gives a fact the wrong type."""
    with pytest.raises(ValueError, match=message):
        parse_repository_profile(document)


@pytest.mark.parametrize(
    ("control_id", "document", "kind", "expected", "reason"),
    [
        ("core/sbom-core", None, "flagship", Applicability.UNKNOWN, "no repository profile"),
        (
            "core/sbom-core",
            profile(scope_domains=None),
            "flagship",
            Applicability.UNKNOWN,
            "no scope_domains",
        ),
        ("core/sbom-core", profile(), "flagship", Applicability.APPLICABLE, "without a condition"),
        (
            "domain/future-crypto",
            profile(include_watch=None),
            "flagship",
            Applicability.UNKNOWN,
            "include_watch",
        ),
        (
            "domain/future-crypto",
            profile(include_watch=False),
            "flagship",
            Applicability.NOT_APPLICABLE,
            "WATCH",
        ),
        (
            "domain/future-crypto",
            profile(),
            "flagship",
            Applicability.APPLICABLE,
            "without a condition",
        ),
        (
            "core/market-law",
            profile(deployable_and_sellable=None),
            "flagship",
            Applicability.UNKNOWN,
            "deployable",
        ),
        (
            "core/market-law",
            profile(deployable_and_sellable=False),
            "flagship",
            Applicability.NOT_APPLICABLE,
            "WHEN",
        ),
        ("core/market-law", profile(), "flagship", Applicability.APPLICABLE, "condition holds"),
        (
            "domain/site-access",
            profile(),
            "website",
            Applicability.NOT_APPLICABLE,
            "'web-publishing' is outside",
        ),
        (
            "domain/site-access",
            profile(scope_domains=["web-publishing"]),
            "website",
            Applicability.APPLICABLE,
            "holds",
        ),
        (
            "domain/site-access",
            profile(scope_domains=["web-publishing"]),
            "flagship",
            Applicability.NOT_APPLICABLE,
            "does not hold",
        ),
        (
            "domain/audio-safety",
            profile(domain=None),
            "flagship",
            Applicability.UNKNOWN,
            "repo.domain",
        ),
        (
            "domain/audio-safety",
            profile(domain="audio-wellness"),
            "flagship",
            Applicability.APPLICABLE,
            "holds",
        ),
        (
            "domain/audio-safety",
            profile(),
            "flagship",
            Applicability.NOT_APPLICABLE,
            "does not hold",
        ),
    ],
)
def test_applicability_follows_class_scope_condition_and_profile(
    control_id: str,
    document: dict[str, Any] | None,
    kind: str,
    expected: Applicability,
    reason: str,
) -> None:
    """Decide each class, scope and condition case, with unknown wherever a fact is missing."""
    answer, why = _decide(control_id, document, kind)
    assert answer is expected
    assert reason in why
