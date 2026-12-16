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
from standards_support import changed_registry, compile_pack, registry_bytes, registry_document

from rigor_foundry.standards_registry import RegistryScope, StandardsRegistryError, parse_registry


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


def test_the_pinned_digest_refuses_any_other_registry() -> None:
    """Refuse registry bytes that are not the pinned registry."""
    with pytest.raises(StandardsRegistryError, match="not the pinned"):
        parse_registry(registry_bytes())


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
        (registry_bytes(changed_registry(semver="")), "lacks a semver"),
    ],
)
def test_malformed_registries_are_refused(data: bytes, message: str) -> None:
    """Refuse a registry whose structure would let a pack be recomputed wrongly."""
    with pytest.raises(StandardsRegistryError, match=message):
        parse_registry(data, expected_sha256=hashlib.sha256(data).hexdigest())
