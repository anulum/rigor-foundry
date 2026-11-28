# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — audit rule-pack and domain coverage tests
"""Verify immutable rule identity and mandatory domain-control mapping."""

from __future__ import annotations

from dataclasses import replace

import pytest

from rigor_foundry.rules import (
    INITIAL_RULE_PACK_VERSION,
    RULE_PACK_SCHEMA_VERSION,
    RULE_PACK_VERSION,
    RULES,
    RULES_BY_ID,
    RuleDefinition,
    rule_pack_digest,
    validate_rule_registry,
)


def test_rule_registry_is_unique_complete_and_content_addressed() -> None:
    """Every scanner identifier has one stable registry definition and pack digest."""
    assert validate_rule_registry() == ()
    assert len(RULES) == len(RULES_BY_ID)
    assert rule_pack_digest() == "8730d7193e403db9af8a56a94aeaab8dd5c2844f265e74924d66e37cd6d73453"
    assert {rule.category for rule in RULES} == {
        "test-authenticity",
        "architecture",
        "godfile",
        "governance",
        "application-security",
        "reliability",
        "supply-chain",
        "container",
        "data-privacy",
        "documentation",
        "scientific",
        "operations",
        "performance",
        "api-compatibility",
        "regulatory-readiness",
        "github-actions",
    }
    assert RULE_PACK_SCHEMA_VERSION == "1.0"
    assert RULE_PACK_VERSION == "rigor-foundry/1.32.0"
    assert {rule.introduced for rule in RULES} == {
        INITIAL_RULE_PACK_VERSION,
        "rigor-foundry/1.2.0",
        "rigor-foundry/1.3.0",
        "rigor-foundry/1.4.0",
        "rigor-foundry/1.5.0",
        "rigor-foundry/1.6.0",
        "rigor-foundry/1.7.0",
        "rigor-foundry/1.8.0",
        "rigor-foundry/1.9.0",
        "rigor-foundry/1.10.0",
        "rigor-foundry/1.11.0",
        "rigor-foundry/1.12.0",
        "rigor-foundry/1.13.0",
        "rigor-foundry/1.14.0",
        "rigor-foundry/1.15.0",
        "rigor-foundry/1.16.0",
        "rigor-foundry/1.17.0",
        "rigor-foundry/1.18.0",
        "rigor-foundry/1.19.0",
        "rigor-foundry/1.20.0",
        "rigor-foundry/1.28.0",
        "rigor-foundry/1.32.0",
    }


def test_rule_pack_digest_binds_version_envelope_and_every_rule_field() -> None:
    """Pack identity changes for version or ordered registry content mutations."""
    baseline = rule_pack_digest()
    assert rule_pack_digest(version="rigor-foundry/1.1.1") != baseline

    variants = (
        (replace(RULES[0], rule_id="TA001-test-double-v2"), *RULES[1:]),
        (replace(RULES[0], category="architecture"), *RULES[1:]),
        (replace(RULES[0], summary=f"{RULES[0].summary} changed"), *RULES[1:]),
        (replace(RULES[0], introduced="rigor-foundry/1.0.1"), *RULES[1:]),
        (RULES[1], RULES[0], *RULES[2:]),
    )
    for changed_rules in variants:
        assert rule_pack_digest(rules=changed_rules) != baseline

    for invalid_version in ("", "latest", "rigor-foundry/01.0.0", "rigor-foundry/1.0"):
        with pytest.raises(ValueError, match="semantic version"):
            rule_pack_digest(version=invalid_version)


@pytest.mark.parametrize(
    "rules, message",
    [
        ((RULES[0], RULES[0]), "unique"),
        ((replace(RULES[0], category="unknown"),), "unsupported category"),
        ((replace(RULES[0], summary=" "),), "summary is empty"),
        ((replace(RULES[0], introduced="unversioned"),), "introduced version"),
        ((replace(RULES[0], rule_id="bad id"),), "identifier is invalid"),
        ((replace(RULES[0], category="architecture"),), "does not match category"),
        ((replace(RULES[0], introduced="rigor-foundry/1.0"),), "introduced version"),
        ((replace(RULES[0], introduced="rigor-foundry/01.0.0"),), "introduced version"),
    ],
)
def test_rule_registry_validation_rejects_ambiguous_metadata(
    rules: tuple[RuleDefinition, ...],
    message: str,
) -> None:
    """Registry validation reports duplicate, unsupported, and empty metadata."""
    assert any(message in error for error in validate_rule_registry(rules))
