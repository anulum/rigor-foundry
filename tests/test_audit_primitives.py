# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — audit protocol primitive tests
"""Verify canonical digests, strict fields, and the compatibility facade."""

import hashlib
import json
from dataclasses import dataclass

import pytest

from rigor_foundry import models
from rigor_foundry.audit_primitives import (
    AUDIT_DOMAINS,
    POLICY_SCHEMA_VERSION,
    REVIEW_SCHEMA_VERSION,
    SCANNER_VERSION,
    SCHEMA_VERSION,
    canonical_digest,
    refuse_unknown_fields,
    require_exact_fields,
    require_integer,
    require_mapping,
    require_record,
    require_string,
    require_string_tuple,
)


def test_canonical_digest_is_order_independent_and_protocol_stable() -> None:
    """Canonical JSON ordering produces one independently derived digest."""
    expected = hashlib.sha256(b'{"a":1,"b":2}').hexdigest()
    assert canonical_digest({"b": 2, "a": 1}) == expected
    assert canonical_digest({"a": 1, "b": 2}) == expected


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_canonical_digest_rejects_nonfinite_numbers(value: float) -> None:
    """Canonical identities reject values outside the interoperable JSON domain."""
    with pytest.raises(ValueError, match="JSON compliant"):
        canonical_digest(value)


def test_strict_field_validators_reject_ambiguous_values() -> None:
    """Protocol fields reject Python values that JSON could blur."""
    with pytest.raises(ValueError, match="string keys"):
        require_mapping({1: "value"}, "record")
    with pytest.raises(ValueError, match="non-empty string"):
        require_string(" ", "record.name")
    with pytest.raises(ValueError, match="integer"):
        require_integer(True, "record.count")
    with pytest.raises(ValueError, match="string array"):
        require_string_tuple(("value",), "record.names")
    with pytest.raises(ValueError, match="fields"):
        require_exact_fields({"expected": 1, "unknown": 2}, frozenset({"expected"}), "record")
    require_exact_fields({"expected": 1}, frozenset({"expected"}), "record")


@pytest.mark.parametrize("text", ["\ud800", "name\udfff", "\ude00\ud83d"])
def test_a_text_that_no_file_can_hold_is_refused(text: str) -> None:
    """JSON escapes can spell half of a character, which UTF-8 cannot write."""
    refusal = "must not contain an unpaired surrogate"
    with pytest.raises(ValueError, match=f"record.name {refusal}"):
        require_string(text, "record.name", allow_empty=True)
    with pytest.raises(ValueError, match=f"record.names items {refusal}"):
        require_string_tuple(["name", text], "record.names")
    with pytest.raises(ValueError, match=f"record keys {refusal}"):
        require_mapping({"name": 1, text: 2}, "record")
    with pytest.raises(ValueError, match=f"record.names items {refusal}"):
        require_string_tuple(["\ud83d", "\ude00"], "record.names")
    with pytest.raises(ValueError, match=f"a record {refusal}") as caught:
        canonical_digest({"name": [text]})
    assert type(caught.value) is ValueError


def test_a_whole_character_outside_the_basic_plane_is_accepted() -> None:
    """The two escapes of one character become that character."""
    text = json.loads('"\\ud83d\\ude00"')
    assert require_string(text, "record.name") == "\N{GRINNING FACE}"
    assert canonical_digest(text) == hashlib.sha256(f'"{text}"'.encode()).hexdigest()


def test_models_facade_preserves_protocol_primitive_exports() -> None:
    """The module split keeps the original public import surface intact."""
    assert AUDIT_DOMAINS
    assert len(AUDIT_DOMAINS) == len(set(AUDIT_DOMAINS))
    assert SCHEMA_VERSION == "1.4"
    assert POLICY_SCHEMA_VERSION == "1.4"
    assert REVIEW_SCHEMA_VERSION == "1.0"
    assert SCANNER_VERSION == "0.3.0"
    assert models.AUDIT_DOMAINS is AUDIT_DOMAINS
    assert models.canonical_digest is canonical_digest


@dataclass(frozen=True)
class Limit:
    """One record with two fields for the tests below."""

    name: str
    seconds: int


def test_unknown_fields_are_named_in_the_order_of_the_alphabet() -> None:
    """Known fields may be missing; every other one is named, and none twice."""
    refuse_unknown_fields({}, {"name"}, "limit")
    refuse_unknown_fields({"name": 1}, {"name", "seconds"}, "limit")
    with pytest.raises(ValueError, match="limit has fields that its schema") as refusal:
        refuse_unknown_fields({"z": 1, "name": 2, "b": 3}, {"name"}, "limit")
    assert str(refusal.value) == "limit has fields that its schema does not know: ['b', 'z']"


def test_a_record_holds_the_fields_of_its_dataclass_and_the_named_others() -> None:
    """The names come from the dataclass, so a new field needs no second list."""
    value = {"name": "scan", "seconds": 5, "schema_version": "1.0"}
    assert require_record(value, Limit, "limit", "schema_version") == value
    assert require_record({"name": "scan"}, Limit, "limit") == {"name": "scan"}
    with pytest.raises(ValueError, match=r"does not know: \['schema_version'\]"):
        require_record(value, Limit, "limit")
    with pytest.raises(ValueError, match="limit must be"):
        require_record([value], Limit, "limit")
