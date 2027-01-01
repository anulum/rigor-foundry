# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — control applicability tests
"""Decide applicability from class, scope, condition and profile, never reading unknown as "no"."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from invalid_arguments import invalid_arguments
from standards_support import (
    parsed_profile,
    practice_entry,
    profile,
    profile_v2,
    registry_bytes,
    registry_with_practices,
)

from rigor_foundry.standard_pack import ControlDefinition
from rigor_foundry.standards_applicability import (
    Applicability,
    RepositoryProfile,
    control_applicability,
    parse_repository_profile,
    stated_sale_trigger,
)
from rigor_foundry.standards_registry import read_registry

_DATA = registry_bytes()
_REGISTRY = read_registry(_DATA, expected_sha256=hashlib.sha256(_DATA).hexdigest())


def _decide(control_id: str, profile_document: dict[str, Any] | None) -> tuple[Applicability, str]:
    """Decide one test-registry control for a profile document."""
    pack = _REGISTRY.packs[control_id.split("/")[0]]
    raw = next(item for item in pack.controls if item["control_id"] == control_id)
    parsed = None if profile_document is None else parsed_profile(profile_document)
    return control_applicability(pack.scope(control_id), ControlDefinition.from_dict(raw), parsed)


def test_a_complete_profile_states_every_fact() -> None:
    """Read every fact of a complete profile."""
    assert parsed_profile() == RepositoryProfile(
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
        (profile(repository=None), "names no repository"),
        (profile(scope_domains="general"), "scope_domains must be a list"),
        (profile(scope_domains=["general", 5]), "scope_domains must be a list"),
        (profile(scope_domains=["general", "general"]), "names a domain twice"),
        (profile(include_watch="yes"), "include_watch must be true or false"),
        (profile(deployable_and_sellable=1), "deployable_and_sellable must be true or false"),
        (profile(schema_version=["x"]), "must be rigor.standards.repository-profile.v1 or rigor"),
        (profile(kind="website"), "unknown fields \\['kind'\\]"),
        (profile_v2(extra=1), "unknown fields \\['extra'\\]"),
    ],
)
def test_malformed_profiles_are_refused(document: object, message: str) -> None:
    """Refuse a profile that is not the schema or gives a fact the wrong type."""
    with pytest.raises(ValueError, match=message):
        parsed_profile(document)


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
            profile_v2(scope_domains=["software-engineering", "web-publishing"], kind="tool"),
            Applicability.NOT_APPLICABLE,
            "does not hold",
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
    [
        None,
        "",
        " ",
        "website ",
        " website",
        "Website",
        "web-site",
        "tools",
        "flagship",
        ["tool"],
        1,
    ],
)
@pytest.mark.parametrize("scope", ["web-publishing", "software-engineering"])
def test_a_kind_that_the_registry_does_not_name_is_refused(kind: object, scope: str) -> None:
    """A misspelt kind is no answer, in and outside the scope of the rule that asks for it."""
    document = profile_v2(kind=kind, scope_domains=[scope])
    with pytest.raises(
        ValueError, match=r"kind must be one that the registry names: \['tool', 'website'\]"
    ):
        parsed_profile(document)


@pytest.mark.parametrize("name", ["", " ", " demo", "demo ", "de\nmo", "\u00a0", 5, ["demo"]])
@pytest.mark.parametrize("field", ["repository", "domain"])
def test_a_name_in_a_profile_is_printable_and_plain(field: str, name: object) -> None:
    """A name that looks like another one, or like none, is refused."""
    with pytest.raises(ValueError, match=f"{field} must be a printable name without spaces"):
        parsed_profile(profile(**{field: name}))


def test_the_domain_of_a_repository_is_no_scope_domain() -> None:
    """The fact that a condition reads may have a name that no entry of the registry has."""
    assert parsed_profile(profile(domain="other")).domain == "other"


@pytest.mark.parametrize(
    "domain",
    ["", " ", "general ", " general", "General", "web-publish", "web publishing", "other"],
)
def test_a_scope_domain_that_the_registry_does_not_have_is_refused(domain: str) -> None:
    """A misspelt scope domain would leave out every rule of the one that was meant."""
    message = (
        rf"scope_domains names \['{domain}'\], and the registry has only "
        r"\['general', 'software-engineering', 'web-publishing'\]"
    )
    for document in (profile, profile_v2):
        with pytest.raises(ValueError, match=message):
            parsed_profile(document(scope_domains=["web-publishing", domain]))


def test_a_scope_domain_may_come_from_a_practice() -> None:
    """The practices of a registry count like its standards, and a silent profile stays silent."""
    registry = registry_with_practices(practice_entry("pages", [], scope_domain="handbooks"))
    stated = parsed_profile(profile(scope_domains=["handbooks"]), registry)
    assert stated.scope_domains == ("handbooks",)
    assert parsed_profile(profile(scope_domains=[])).scope_domains == ()
    assert parsed_profile(profile(scope_domains=None)).scope_domains is None


@pytest.mark.parametrize("names", ["website", ["website"], ("website",), b"website"])
@pytest.mark.parametrize(("argument", "what"), [("kinds", "kinds"), ("domains", "scope domains")])
def test_the_names_of_the_registry_are_a_set(
    pytestconfig: pytest.Config, names: Any, argument: str, what: str
) -> None:
    """A text in their place would accept each part of a name, so it is refused at once."""
    for stated in ({}, {"kind": "web"}):
        with (
            pytest.raises(ValueError, match=f"the {what} of the registry must be a set of names"),
            invalid_arguments(pytestconfig, "standards_applicability", argument, "names"),
        ):
            parse_repository_profile(profile_v2(scope_domains=None, **stated), **{argument: names})


def test_a_profile_needs_the_names_of_the_registry() -> None:
    """Without the registry no kind and no scope domain is accepted, the rest is read."""
    with pytest.raises(ValueError, match="kind must be one that the registry names"):
        parse_repository_profile(profile_v2(kind="website", scope_domains=None))
    with pytest.raises(ValueError, match=r"scope_domains names .* the registry has only"):
        parse_repository_profile(profile())
    read = parse_repository_profile(profile_v2(scope_domains=None))
    assert read == parsed_profile(profile(scope_domains=None))


@pytest.mark.parametrize("stated", [True, False, None])
@pytest.mark.parametrize("form", [profile, profile_v2])
def test_the_sale_is_read_without_a_registry(
    form: Callable[..., dict[str, Any]], stated: bool | None
) -> None:
    """The names that only a registry has are left alone, also a kind that no registry has."""
    kind = {"kind": "website"} if form is profile_v2 else {}
    document = form(deployable_and_sellable=stated, scope_domains=["web-publishing"], **kind)
    assert stated_sale_trigger(document, "demo") is stated
    del document["deployable_and_sellable"]
    assert stated_sale_trigger(document, "demo") is None


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ([], "must be rigor.standards.repository-profile.v1"),
        (profile(kind="website"), "unknown fields"),
        (profile(repository=None), "the repository profile is for no repository, not demo"),
        (profile(repository="other"), "the repository profile is for other, not demo"),
        (profile(deployable_and_sellable="yes"), "deployable_and_sellable must be true or false"),
    ],
)
def test_the_sale_of_another_profile_is_refused(document: object, message: str) -> None:
    """A malformed profile and one of another repository state nothing about this one."""
    with pytest.raises(ValueError, match=message):
        stated_sale_trigger(document, "demo")


def test_the_place_in_the_audit_is_no_kind() -> None:
    """The earlier form of the call works, and its last argument decides nothing."""
    pack = _REGISTRY.packs["domain"]
    control = ControlDefinition.from_dict(
        next(item for item in pack.controls if item["control_id"] == "domain/site-access")
    )
    parsed = parsed_profile(profile(scope_domains=["web-publishing"]))
    for place in ("flagship", "website"):
        answer, _ = control_applicability(pack.scope("domain/site-access"), control, parsed, place)
        assert answer is Applicability.UNKNOWN
