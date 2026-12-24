# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — standards registry recomputation tests
"""Recompute packs from a registry and refuse registries that are not pinned or not well formed."""

from __future__ import annotations

import copy
import hashlib
from typing import Any

import pytest
from standards_support import (
    changed_registry,
    compile_pack,
    practice_entry,
    registry_bytes,
    registry_document,
    registry_with_practices,
)

from rigor_foundry.standards_registry import (
    PRACTICE_CLASS,
    RegistryScope,
    StandardsRegistryError,
    parse_registry,
)


def _parse(document: dict[str, Any] | None = None) -> dict[str, Any]:
    """Parse a registry pinned to its own bytes."""
    data = registry_bytes(document)
    return parse_registry(data, expected_sha256=hashlib.sha256(data).hexdigest())


def test_recomputed_packs_equal_the_packs_the_pack_model_compiles() -> None:
    """Give the same source digest and controls as packs built through the pack model."""
    packs = _parse()
    assert sorted(packs) == ["core", "domain"]
    for pack_id, expected in packs.items():
        compiled = compile_pack(pack_id)
        assert expected.source_digest == compiled["source_digest"]
        assert expected.controls == tuple(compiled["controls"])
        assert expected.control_ids() == tuple(item["control_id"] for item in compiled["controls"])
    assert packs["core"].scope("core/market-law") == RegistryScope("WHEN", "general")
    assert packs["domain"].scope("domain/site-access") == RegistryScope("NOW", "web-publishing")


def test_practices_form_a_pack_whose_controls_no_repository_can_claim() -> None:
    """Recompute the practices as the pack model compiles them, and keep them apart."""
    document = registry_with_practices()
    packs = _parse(document)
    assert sorted(packs) == ["core", "domain", "practices"]
    expected, compiled = packs["practices"], compile_pack("practices", document=document)
    assert expected.source_digest == compiled["source_digest"]
    assert expected.controls == tuple(compiled["controls"])
    assert expected.checker_rows == (
        ("practices/automated-tests", ()),
        ("practices/signed-work", ("F20", "R04")),
        ("practices/static-typing", ("F04",)),
    )
    assert expected.scope("practices/signed-work") == RegistryScope(PRACTICE_CLASS, "general")
    assert expected.standard_control_ids() == ()
    assert packs["core"].standard_control_ids() == packs["core"].control_ids()
    assert packs["core"] == _parse()["core"]


def test_a_pack_may_hold_a_standard_and_a_practice() -> None:
    """Sort both kinds of one pack together, as the pack's source digest covers them."""
    document = registry_with_practices(practice_entry("code-review", ["F20"], pack_id="core"))
    pack = _parse(document)["core"]
    compiled = compile_pack("core", document=document)
    assert (pack.source_digest, pack.controls) == (
        compiled["source_digest"],
        tuple(compiled["controls"]),
    )
    assert "core/code-review" in pack.control_ids()
    assert "core/code-review" not in pack.standard_control_ids()


def test_the_pinned_digest_refuses_any_other_registry() -> None:
    """Refuse registry bytes that are not the pinned registry."""
    with pytest.raises(StandardsRegistryError, match="not the pinned"):
        parse_registry(registry_bytes())


def _without_identifier() -> dict[str, Any]:
    """Return a registry whose first standard has no identifier at all."""
    document = registry_document()
    del document["standards"][0]["standard_id"]
    return document


def _duplicate() -> dict[str, Any]:
    """Return a registry that lists one standard twice."""
    document = registry_document()
    document["standards"].append(copy.deepcopy(document["standards"][0]))
    return document


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"{", "standards registry"),
        (b"[]", "holds no standards list"),
        (b'{"standards": []}', "holds no standards list"),
        (b'{"standards": [1]}', "is not an object"),
        (registry_bytes(changed_registry(standard_id="")), "lacks a standard_id"),
        (registry_bytes(_without_identifier()), "standard None lacks a standard_id"),
        (registry_bytes(_duplicate()), "appears twice"),
        (registry_bytes(changed_registry(**{"class": "LATER"})), "unknown class"),
        (registry_bytes(changed_registry(scope_domain="")), "lacks a scope_domain"),
        (registry_bytes(changed_registry(pack_id=None)), "lacks a pack_id"),
        (registry_bytes(changed_registry(condition={"op": "bogus"})), "condition"),
        (registry_bytes(changed_registry(default_applicable="yes")), "not boolean"),
        (
            registry_bytes(changed_registry(evidence={"contract_id": "x"})),
            "evidence must hold exactly",
        ),
        (registry_bytes(changed_registry(remediation=[])), "remediation must hold exactly"),
        (registry_bytes(changed_registry(semver="")), "standard 'sbom-core' lacks a semver"),
        (registry_bytes(changed_registry(semver=1.1)), "standard 'sbom-core' lacks a semver"),
        (registry_bytes(changed_registry(**{"class": ["NOW"]})), "unknown class"),
        (registry_bytes(changed_registry(practice_id="x")), "practice 'x' stands in the wrong"),
        (registry_bytes({**registry_document(), "practices": {}}), "practices are not a list"),
        (registry_bytes({**registry_document(), "practices": [1]}), "is not an object"),
        (
            registry_bytes(
                {**registry_document(), "practices": [registry_document()["standards"][0]]}
            ),
            "standard 'sbom-core' stands in the wrong list",
        ),
        (
            registry_bytes(registry_with_practices(practice_entry("a", [], standard_id="a"))),
            "practice 'a' stands in the wrong list",
        ),
        (registry_bytes(registry_with_practices(practice_entry("", []))), "lacks a practice_id"),
        (
            registry_bytes(registry_with_practices(practice_entry("sbom-core", []))),
            "practice 'sbom-core' appears twice",
        ),
        (
            registry_bytes(registry_with_practices(practice_entry("a", [], scope_domain=""))),
            "practice 'a' lacks a scope_domain",
        ),
        (
            registry_bytes(
                registry_with_practices({**practice_entry("a", []), "checker_rows": None})
            ),
            "practice 'a' lacks a list of checker rows",
        ),
        (
            registry_bytes(registry_with_practices(practice_entry("a", ["F04", ""]))),
            "practice 'a' lacks a list of checker rows",
        ),
        (
            registry_bytes(
                registry_with_practices({**practice_entry("a", []), "checker_rows": ["F04", 5]})
            ),
            "practice 'a' lacks a list of checker rows",
        ),
        (
            registry_bytes(registry_with_practices(practice_entry("a", ["F04", "F04"]))),
            "practice 'a' names a checker row twice",
        ),
    ],
)
def test_malformed_registries_are_refused(data: bytes, message: str) -> None:
    """Refuse a registry whose structure would let a pack be recomputed wrongly."""
    with pytest.raises(StandardsRegistryError, match=message):
        parse_registry(data, expected_sha256=hashlib.sha256(data).hexdigest())
