# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of repository facts in a profile lock
"""Resolve locks from real registry packs, and hold them against the standards audit."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest
from release_export_support import Parts, build_release
from signing_fixtures import trust_store
from standards_support import (
    compile_pack,
    profile,
    registry_bytes,
    registry_document,
)
from test_oscal_export import _lock as legacy_lock

from rigor_foundry.condition_language import ConditionExpression
from rigor_foundry.cra_policy import CraPolicy
from rigor_foundry.effective_profile import (
    EffectiveProfileLock,
    PackVerification,
    ProfileResolution,
)
from rigor_foundry.locked_repository import LockedRepository
from rigor_foundry.profile_resolution import RepositoryFacts, resolve_effective_profile
from rigor_foundry.project_profile import (
    REQUIRED_INTENT_CATEGORIES,
    PackSelection,
    ProjectIntent,
    ProjectProfile,
    RequirementBinding,
    RequirementCategory,
)
from rigor_foundry.standard_pack import StandardPack, TargetLevel
from rigor_foundry.standards_admission import BASELINE_LICENCE

NOW = "2026-07-15T12:00:00Z"
FIELDS = ("repository", "kind", "repository_profile_sha256", "registry_sha256")


def resolve(
    registry: bytes,
    repository_profile: bytes | None,
    *,
    kind: str = "flagship",
    maturity: TargetLevel = "production",
    known: bytes | None = None,
    cra_policy: CraPolicy | None = None,
) -> ProfileResolution:
    """Resolve the packs of a registry for one repository.

    ``known`` is the registry the facts come from, when it is another one.
    """
    document = json.loads(registry)
    names = {entry["pack_id"] for entries in _lists(document) for entry in entries}
    packs = tuple(
        StandardPack.from_dict(compile_pack(name, document=document)) for name in sorted(names)
    )
    store = trust_store("trusted-key")
    project = ProjectProfile.build(
        profile_id="demo",
        intent=ProjectIntent.build(
            risk_class="production",
            regulatory_classes=(),
            target_maturity=maturity,
            requirements=tuple(
                RequirementBinding.build(cast(RequirementCategory, category), ("explicit",))
                for category in sorted(REQUIRED_INTENT_CATEGORIES)
            ),
        ),
        packs=tuple(
            PackSelection.build(
                pack_id=pack.pack_id,
                version=pack.version,
                source_digest=pack.source_digest,
                pack_digest=pack.pack_digest,
                trusted_key_ids=(pack.signature.key_id,),
            )
            for pack in packs
        ),
        variables=(),
        assignments=(),
        applicability=(),
        overlays=(),
        waivers=(),
        created_by="profile-owner",
        created_at=NOW,
    )
    return resolve_effective_profile(
        project,
        packs=packs,
        verifications=tuple(
            PackVerification.build(pack=pack, trust_store=store, verified_at=NOW) for pack in packs
        ),
        adapters=(),
        trust_store=store,
        allowed_licences=(BASELINE_LICENCE,),
        toolchain_digest="9" * 64,
        resolved_at=NOW,
        cra_policy=cra_policy,
        repository=(
            None
            if repository_profile is None
            else RepositoryFacts.from_files(
                profile=repository_profile, registry=known or registry, kind=kind
            )
        ),
    )


def _lists(document: dict[str, Any]) -> list[list[dict[str, Any]]]:
    """Return the lists of entries a registry holds."""
    return [document["standards"], document.get("practices", [])]


def described(**changes: Any) -> bytes:
    """Return the bytes of the demo repository's profile with some facts changed."""
    return json.dumps(profile(**changes)).encode()


def applied(resolution: ProfileResolution) -> set[str]:
    """Return the names of the controls a ready lock applies."""
    assert resolution.lock is not None, resolution.contradictions
    return {
        item.control.control_id.split("/")[1]
        for item in resolution.lock.controls
        if item.applicable
    }


ALWAYS = {"sbom-core", "signed-releases", "demo-licensing", "demo-badged"}
_WEB = {
    "schema_version": "rigor.standards.repository-profile.v2",
    "scope_domains": ["web-publishing"],
}


@pytest.mark.parametrize(
    ("changes", "more"),
    [
        ({}, {"market-law", "future-crypto"}),
        ({"deployable_and_sellable": False}, {"future-crypto"}),
        ({"include_watch": False}, {"market-law"}),
        (
            {**_WEB, "kind": "website"},
            {"market-law", "future-crypto", "site-access"},
        ),
        ({"domain": "audio-wellness"}, {"market-law", "future-crypto", "audio-safety"}),
    ],
)
def test_the_facts_of_the_repository_decide(changes: dict[str, Any], more: set[str]) -> None:
    """Class, scope domain and condition count, each fact on its own."""
    assert applied(resolve(registry_bytes(), described(**changes))) == ALWAYS | more


@pytest.mark.parametrize("place", ["flagship", "member", "profile"])
@pytest.mark.parametrize("changes", [{"scope_domains": ["web-publishing"]}, _WEB])
def test_a_website_that_does_not_say_so_blocks_the_lock(
    changes: dict[str, Any], place: str
) -> None:
    """The place in the audit is no kind, and only the rule that asks for the kind stops."""
    resolution = resolve(registry_bytes(), described(**changes), kind=place)
    assert resolution.lock is None
    assert [(item.code, item.subject, item.detail) for item in resolution.contradictions] == [
        (
            "unknown-applicability",
            "domain/site-access",
            "the condition needs facts the profile does not give: ['repo.kind']",
        )
    ]


def test_a_kind_is_compared_with_the_whole_registry() -> None:
    """A name that no condition knows is refused, whatever the profile leaves out."""
    with pytest.raises(ValueError, match=r"the registry names: \['tool', 'website'\]"):
        resolve(registry_bytes(), described(**{**_WEB, "kind": "web-site"}))


def test_without_the_facts_a_condition_on_them_is_false() -> None:
    """The lock of the first two schemas loses the law of a sold product."""
    resolution = resolve(registry_bytes(), None)
    assert applied(resolution) == ALWAYS | {"future-crypto"}
    assert resolution.lock is not None
    assert resolution.lock.to_dict()["schema_version"] == "1.0"
    assert "repository_facts" not in resolution.lock.to_dict()


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"deployable_and_sellable": False, "include_watch": False, "domain": "other"},
        {**_WEB, "kind": "website"},
        {**_WEB, "kind": "website", "scope_domains": ["software-engineering"]},
    ],
)
def test_the_lock_applies_what_the_audit_applies(tmp_path: Path, changes: dict[str, Any]) -> None:
    """The audit of a real commit and the lock give the same answer and the same reason."""
    files = build_release(tmp_path / "demo", Parts(profile=changes)).files
    audit = json.loads(files.audit)
    lock = resolve(files.registry, files.profile, kind=audit["kind"]).lock
    assert lock is not None and lock.repository_facts is not None
    entries = [*audit["controls"], *audit["practices"]]
    assert {
        item.control.control_id: (item.applicable, item.applicability_rationale)
        for item in lock.controls
    } == {
        row["control_id"]: (row["applicability"] == "applicable", row["reasons"][1]["detail"])
        for row in entries
    }
    facts = lock.repository_facts
    assert (facts.repository, facts.kind) == (audit["repository"], audit["kind"])
    assert facts.repository_profile_sha256 == audit["inputs"]["repository_profile_sha256"]
    assert facts.registry_sha256 == audit["inputs"]["registry_sha256"]


def test_a_missing_fact_blocks_the_lock() -> None:
    """Silence of the profile is not read as a no."""
    silent = resolve(registry_bytes(), described(deployable_and_sellable=None))
    assert silent.lock is None
    (problem,) = silent.contradictions
    assert (problem.code, problem.subject) == ("unknown-applicability", "core/market-law")
    assert problem.detail == "the repository profile does not state deployable_and_sellable"
    assert hashlib.sha256(registry_bytes()).hexdigest() in problem.sources


def test_a_control_outside_the_registry_blocks_the_lock() -> None:
    """A pack that was compiled from another registry has no scope here."""
    other = registry_document()
    other["standards"] = [e for e in other["standards"] if e["standard_id"] != "sbom-core"]
    resolution = resolve(registry_bytes(), described(), known=registry_bytes(other))
    assert [(item.subject, item.detail) for item in resolution.contradictions] == [
        ("core/sbom-core", "the registry does not hold the control")
    ]


def test_the_maturity_of_the_project_still_counts() -> None:
    """A control above the project's level stays out, and the lock says why."""
    document = registry_document()
    document["standards"][0]["target_level"] = "enterprise"
    registry = registry_bytes(document)
    assert "sbom-core" in applied(resolve(registry, described(), maturity="enterprise"))
    resolution = resolve(registry, described(), maturity="production")
    assert resolution.lock is not None
    reasons = {
        item.control.control_id: item.applicability_rationale for item in resolution.lock.controls
    }
    assert "sbom-core" not in applied(resolution)
    assert reasons["core/sbom-core"] == ("target level enterprise is above the project maturity")
    assert reasons["core/demo-licensing"] == "in scope, without a condition"


def test_a_condition_of_the_wrong_type_blocks_the_lock() -> None:
    """A comparison that cannot be made is no answer."""
    document = registry_document()
    document["standards"][0]["condition"] = ConditionExpression.build(
        "gt", reference="repo.domain", value=2
    ).to_dict()
    resolution = resolve(registry_bytes(document), described())
    assert [(item.code, item.subject) for item in resolution.contradictions] == [
        ("condition-type-error", "core/sbom-core")
    ]


def _cra() -> CraPolicy:
    """Return one CRA policy."""
    return CraPolicy.build(
        applicability="required",
        rationale="explicit CRA scope",
        product_key="widget",
        disclosure_policy_path="SECURITY.md",
        state_evidence_id="cra-state",
    )


@pytest.mark.parametrize("cra", [False, True])
def test_the_new_lock_is_read_back(cra: bool) -> None:
    """The facts are part of the digest, with and without a CRA policy."""
    resolution = resolve(registry_bytes(), described(), cra_policy=_cra() if cra else None)
    assert resolution.lock is not None
    document = json.loads(json.dumps(resolution.lock.to_dict()))
    assert (document["schema_version"], document["resolver_version"]) == ("1.2", "0.2.0")
    assert ("cra_policy_digest" in document) is cra
    assert EffectiveProfileLock.from_dict(document) == resolution.lock
    document["repository_facts"]["kind"] = "website"
    with pytest.raises(ValueError, match="lock digest does not match"):
        EffectiveProfileLock.from_dict(document)


def test_the_first_lock_form_keeps_its_bytes() -> None:
    """The digest is that of the release that froze the format."""
    lock, _controls = legacy_lock()
    assert lock.lock_digest == "bb058ff69905fceab6f34cd048634287293a5f4947adccef30eb8f14a64d6c7e"


def _changed(field: str, value: object) -> dict[str, Any]:
    """Return a serialised new lock with one top-level field changed, or removed for None."""
    lock = resolve(registry_bytes(), described()).lock
    assert lock is not None
    document: dict[str, Any] = {**lock.to_dict(), field: value}
    return {name: item for name, item in document.items() if item is not None}


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("schema_version", "1.0", "only effective-profile lock schema 1.2 carries repository"),
        ("repository_facts", None, "only effective-profile lock schema 1.2 carries repository"),
        ("resolver_version", "0.1.0", "unsupported effective-profile resolver version"),
        ("repository_facts", [], "lock.repository_facts must be"),
        ("repository_facts", {"kind": "flagship"}, "has missing or unknown fields"),
    ],
)
def test_a_lock_cannot_mix_the_forms(field: str, value: object, message: str) -> None:
    """Schema, resolver version and facts belong together."""
    with pytest.raises(ValueError, match=message):
        EffectiveProfileLock.from_dict(_changed(field, value))


def test_an_old_lock_cannot_carry_the_facts() -> None:
    """A reader of the old schema would not see them."""
    lock, _controls = legacy_lock()
    facts = dict(zip(FIELDS, ("demo", "flagship", "a" * 64, "b" * 64), strict=True))
    with pytest.raises(ValueError, match=r"only effective-profile lock schema 1\.2 carries"):
        EffectiveProfileLock.from_dict({**lock.to_dict(), "repository_facts": facts})


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", ["", "a b", 7, None])
def test_malformed_facts_are_refused(field: str, value: object) -> None:
    """Each of the four facts is checked, also when the record is made in Python."""
    facts: dict[str, Any] = dict(
        zip(FIELDS, ("demo", "flagship", "a" * 64, "b" * 64), strict=True)
    )
    assert LockedRepository.from_dict(facts).to_dict() == facts
    with pytest.raises(ValueError, match="has missing or unknown fields"):
        LockedRepository.from_dict({**facts, "more": value})
    with pytest.raises(ValueError, match=rf"repository_facts\.{field}"):
        LockedRepository.from_dict({**facts, field: value})
    with pytest.raises(ValueError, match=rf"repository_facts\.{field}"):
        LockedRepository(**{**facts, field: value})
