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
from invalid_arguments import invalid_arguments
from standards_support import profile, profile_v2, registry_bytes

from rigor_foundry.standard_pack import ControlDefinition
from rigor_foundry.standards_applicability import (
    Applicability,
    RepositoryProfile,
    control_applicability,
    parse_repository_profile,
)
from rigor_foundry.standards_registry import parse_registry, repository_kinds

_DATA = registry_bytes()
_PACKS = parse_registry(_DATA, expected_sha256=hashlib.sha256(_DATA).hexdigest())


def _decide(control_id: str, profile_document: dict[str, Any] | None) -> tuple[Applicability, str]:
    """Decide one test-registry control for a profile document."""
    pack = _PACKS[control_id.split("/")[0]]
    raw = next(item for item in pack.controls if item["control_id"] == control_id)
    parsed = (
        None
        if profile_document is None
        else parse_repository_profile(profile_document, kinds=repository_kinds(_PACKS))
    )
    return control_applicability(pack.scope(control_id), ControlDefinition.from_dict(raw), parsed)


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
        (profile(schema_version=["x"]), "must be rigor.standards.repository-profile.v1 or rigor"),
        (profile(kind="website"), "unknown fields \\['kind'\\]"),
        (profile_v2(extra=1), "unknown fields \\['extra'\\]"),
    ],
)
def test_malformed_profiles_are_refused(document: object, message: str) -> None:
    """Refuse a profile that is not the schema or gives a fact the wrong type."""
    with pytest.raises(ValueError, match=message):
        parse_repository_profile(document)


@pytest.mark.parametrize(
    ("control_id", "document", "expected", "reason"),
    [
        ("core/sbom-core", None, Applicability.UNKNOWN, "no repository profile"),
        (
            "core/sbom-core",
            profile(scope_domains=None),
            Applicability.UNKNOWN,
            "no scope_domains",
        ),
        ("core/sbom-core", profile(), Applicability.APPLICABLE, "without a condition"),
        (
            "domain/future-crypto",
            profile(include_watch=None),
            Applicability.UNKNOWN,
            "include_watch",
        ),
        (
            "domain/future-crypto",
            profile(include_watch=False),
            Applicability.NOT_APPLICABLE,
            "WATCH",
        ),
        (
            "domain/future-crypto",
            profile(),
            Applicability.APPLICABLE,
            "without a condition",
        ),
        (
            "core/market-law",
            profile(deployable_and_sellable=None),
            Applicability.UNKNOWN,
            "deployable",
        ),
        (
            "core/market-law",
            profile(deployable_and_sellable=False),
            Applicability.NOT_APPLICABLE,
            "WHEN",
        ),
        ("core/market-law", profile(), Applicability.APPLICABLE, "condition holds"),
        (
            "domain/site-access",
            profile_v2(kind="website"),
            Applicability.NOT_APPLICABLE,
            "'web-publishing' is outside",
        ),
        (
            "domain/site-access",
            profile_v2(scope_domains=["web-publishing"], kind="website"),
            Applicability.APPLICABLE,
            "holds",
        ),
        (
            "domain/site-access",
            profile(scope_domains=["web-publishing"]),
            Applicability.UNKNOWN,
            "['repo.kind']",
        ),
        (
            "domain/site-access",
            profile_v2(scope_domains=["web-publishing"]),
            Applicability.UNKNOWN,
            "['repo.kind']",
        ),
        (
            "domain/audio-safety",
            profile(domain=None),
            Applicability.UNKNOWN,
            "repo.domain",
        ),
        (
            "domain/audio-safety",
            profile(domain="audio-wellness"),
            Applicability.APPLICABLE,
            "holds",
        ),
        (
            "domain/audio-safety",
            profile(),
            Applicability.NOT_APPLICABLE,
            "does not hold",
        ),
    ],
)
def test_applicability_follows_class_scope_condition_and_profile(
    control_id: str,
    document: dict[str, Any] | None,
    expected: Applicability,
    reason: str,
) -> None:
    """Decide each class, scope and condition case, with unknown wherever a fact is missing."""
    answer, why = _decide(control_id, document)
    assert answer is expected
    assert reason in why


@pytest.mark.parametrize(
    "kind",
    [None, "", " ", "website ", " website", "Website", "web-site", "flagship", ["website"], 1],
)
@pytest.mark.parametrize("scope", ["web-publishing", "software-engineering"])
def test_a_kind_that_the_registry_does_not_name_is_refused(kind: object, scope: str) -> None:
    """A misspelt kind is no answer, in and outside the scope of the rule that asks for it."""
    document = profile_v2(kind=kind, scope_domains=[scope])
    with pytest.raises(
        ValueError, match=r"kind must be one that the registry names: \['website'\]"
    ):
        parse_repository_profile(document, kinds=repository_kinds(_PACKS))


@pytest.mark.parametrize("kind", ["", "web", "site", "website", None])
@pytest.mark.parametrize("kinds", ["website", ["website"], ("website",), b"website"])
def test_the_names_of_the_registry_are_a_set(
    pytestconfig: pytest.Config, kinds: Any, kind: str | None
) -> None:
    """A text in their place would accept each part of a name, so it is refused at once."""
    stated = {} if kind is None else {"kind": kind}
    with (
        pytest.raises(ValueError, match="the kinds of the registry must be a set of names"),
        invalid_arguments(pytestconfig, "standards_applicability", "kinds", "kinds"),
    ):
        parse_repository_profile(
            profile_v2(scope_domains=["web-publishing"], **stated), kinds=kinds
        )


def test_a_kind_needs_the_names_of_the_registry() -> None:
    """Without the registry no kind is accepted, and a profile without one is read."""
    with pytest.raises(ValueError, match="kind must be one that the registry names"):
        parse_repository_profile(profile_v2(kind="website"))
    assert parse_repository_profile(profile_v2()) == parse_repository_profile(profile())


def test_the_place_in_the_audit_is_no_kind() -> None:
    """The earlier form of the call works, and its last argument decides nothing."""
    pack = _PACKS["domain"]
    control = ControlDefinition.from_dict(
        next(item for item in pack.controls if item["control_id"] == "domain/site-access")
    )
    parsed = parse_repository_profile(profile(scope_domains=["web-publishing"]))
    for place in ("flagship", "website"):
        answer, _ = control_applicability(pack.scope("domain/site-access"), control, parsed, place)
        assert answer is Applicability.UNKNOWN
