# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — RFC 8785 canonicalisation tests
"""Hold the canonical JSON bytes to RFC 8785's own examples and its number rules."""

from __future__ import annotations

import hashlib
import struct

import pytest

from rigor_foundry.jcs import (
    MAX_NESTING,
    MAX_SAFE_INTEGER,
    CanonicalJsonError,
    canonical_json_bytes,
    jcs_sha256,
    load_json_document,
)


def _double(bits: str) -> float:
    """Return the IEEE 754 double with the given big-endian bit pattern."""
    value: float = struct.unpack(">d", bytes.fromhex(bits))[0]
    return value


def test_the_rfc_example_document_serialises_exactly() -> None:
    """RFC 8785 section 3.2.4: numbers, escapes, literals and member order together."""
    document = {
        "numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
        "string": "€$\u000f\u000aA'B\u0022\u005c\\\"/",
        "literals": [None, True, False],
    }
    assert (
        canonical_json_bytes(document)
        == (
            '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
            '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
        ).encode()
    )


def test_members_sort_by_utf16_code_units() -> None:
    """RFC 8785 section 3.2.3: a character outside the BMP sorts by its surrogates."""
    names = ["€", "\r", "דּ", "1", "\U0001f600", "\u0080", "ö"]
    document = {name: index for index, name in enumerate(names)}
    expected = ["\r", "1", "\u0080", "ö", "€", "\U0001f600", "דּ"]
    assert canonical_json_bytes(document) == (
        "{" + ",".join(f'"{name}":{names.index(name)}' for name in expected) + "}"
    ).replace("\r", "\\r").encode("utf-8")


@pytest.mark.parametrize(
    ("bits", "text"),
    [
        ("0000000000000001", "5e-324"),
        ("8000000000000000", "0"),
        ("7fefffffffffffff", "1.7976931348623157e+308"),
        ("4340000000000000", "9007199254740992"),
        ("4430000000000000", "295147905179352830000"),
        ("44b52d02c7e14af5", "9.999999999999997e+22"),
        ("44b52d02c7e14af6", "1e+23"),
        ("3eb0c6f7a0b5ed8d", "0.000001"),
        ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"),
        ("41b3de4355555553", "333333333.3333332"),
        ("41b3de4355555556", "333333333.3333334"),
        ("c3e0000000000000", "-9223372036854776000"),
        ("3e45798ee2308c3a", "1e-8"),
    ],
)
def test_doubles_format_as_ecmascript_does(bits: str, text: str) -> None:
    """Each placement rule: whole digits, a fraction, leading zeros and both exponents."""
    assert canonical_json_bytes(_double(bits)) == text.encode("ascii")


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (123.0, "123"),
        (1e-7, "1e-7"),
        (0.00001, "0.00001"),
        (-1.25e-8, "-1.25e-8"),
        (1.5e300, "1.5e+300"),
        (0.1, "0.1"),
        (-0.0, "0"),
    ],
)
def test_the_boundaries_between_notations(value: float, text: str) -> None:
    """Fixed notation reaches 21 digits; below 1e-6 and from 1e21 the exponent appears."""
    assert canonical_json_bytes(value) == text.encode("ascii")


def test_integers_within_the_safe_range_and_literals() -> None:
    """Integers serialise exactly; booleans are literals, never numbers."""
    assert MAX_SAFE_INTEGER == 9_007_199_254_740_991
    assert canonical_json_bytes([0, -1, MAX_SAFE_INTEGER, -MAX_SAFE_INTEGER, True, False]) == (
        f"[0,-1,{MAX_SAFE_INTEGER},-{MAX_SAFE_INTEGER},true,false]".encode("ascii")
    )
    assert canonical_json_bytes(("a", 1)) == b'["a",1]'


@pytest.mark.parametrize("value", [MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER - 1])
def test_integers_beyond_the_safe_range_are_refused(value: int) -> None:
    """I-JSON: a double cannot hold the integer exactly, so it is refused."""
    with pytest.raises(CanonicalJsonError, match="safe range"):
        canonical_json_bytes({"n": value})


def test_strings_escape_only_what_rfc_8785_requires() -> None:
    """Short escapes, lowercase hex for other controls, everything else literal."""
    text = '"\\\b\t\n\f\r\x00\x1f\x7f é€\U0001f600'
    assert canonical_json_bytes(text) == (
        '"\\"\\\\\\b\\t\\n\\f\\r\\u0000\\u001f\x7f é€\U0001f600"'.encode()
    )


@pytest.mark.parametrize("value", ["\ud800", "\udfff", {"\udc00": 1}])
def test_unpaired_surrogates_are_refused(value: object) -> None:
    """A lone surrogate has no UTF-8 encoding, in a value or a member name."""
    with pytest.raises(CanonicalJsonError, match="unpaired surrogate"):
        canonical_json_bytes(value)


def test_the_characters_beside_the_surrogates_are_kept() -> None:
    """The last character before the surrogates and the first one after them are text."""
    assert canonical_json_bytes("\ud7ff\ue000") == b'"\xed\x9f\xbf\xee\x80\x80"'


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_numbers_are_refused(value: float) -> None:
    """JSON has no NaN or infinities."""
    with pytest.raises(CanonicalJsonError, match="finite"):
        canonical_json_bytes([value])


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ({1: "a"}, "member names must be strings"),
        ({"a": {2, 3}}, "set is not a JSON value"),
        (b"bytes", "bytes is not a JSON value"),
    ],
)
def test_values_outside_json_are_refused(value: object, message: str) -> None:
    """Only JSON's own value kinds serialise."""
    with pytest.raises(CanonicalJsonError, match=message):
        canonical_json_bytes(value)


def test_nesting_is_bounded() -> None:
    """The deepest accepted value has 128 levels below the top, lists and objects alike."""
    assert MAX_NESTING == 128
    accepted: object = []
    members: object = {}
    for _ in range(128):
        accepted = [accepted]
        members = {"a": members}
    assert canonical_json_bytes(accepted) == b"[" * 129 + b"]" * 129
    assert canonical_json_bytes(members) == b'{"a":' * 128 + b"{}" + b"}" * 128
    for deeper in ([accepted], {"a": members}, [members], {"a": accepted}):
        with pytest.raises(CanonicalJsonError, match="nest deeper than 128 levels"):
            canonical_json_bytes(deeper)


def test_the_digest_is_sha256_of_the_canonical_bytes() -> None:
    """The empty findings list has the digest the plan admission vector carries."""
    assert jcs_sha256([]) == hashlib.sha256(b"[]").hexdigest()
    assert jcs_sha256([]) == "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    assert jcs_sha256({"b": 1.0, "a": [2]}) == hashlib.sha256(b'{"a":[2],"b":1}').hexdigest()


def test_a_strict_document_loads() -> None:
    """Strict UTF-8 JSON parses, numbers included."""
    assert load_json_document(b'{"a": [1, 2.5, "\xc3\xa9"]}', label="doc") == {"a": [1, 2.5, "é"]}


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b'{"a": 1, "a": 2}', "doc repeats the member name 'a'"),
        (b"[NaN]", "doc contains the non-JSON constant NaN"),
        (b"[Infinity]", "doc contains the non-JSON constant Infinity"),
        (b"[-Infinity]", "doc contains the non-JSON constant -Infinity"),
        (b'["\xff"]', "doc is not UTF-8"),
        (b"\xef\xbb\xbf[]", "doc is not JSON"),
        (b"[1,]", "doc is not JSON"),
        (b"[" * 200_000 + b"]" * 200_000, "doc nests too deeply"),
    ],
)
def test_documents_outside_strict_json_are_refused(data: bytes, message: str) -> None:
    """Repeated names, non-JSON constants, other encodings and excessive depth."""
    with pytest.raises(CanonicalJsonError, match=message):
        load_json_document(data, label="doc")
