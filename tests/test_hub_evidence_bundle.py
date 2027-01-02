# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — reader of a hub's signed evidence bundle
"""Read real and altered evidence bundles.

An altered document is signed again, unless the signature is what the test alters, so
no refusal can hide behind a broken signature.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest
from hub_bundle_support import (
    HubSigner,
    Row,
    base64url,
    bundle,
    compact,
    journal,
    tree_path,
    tree_root,
)
from hypothesis import given, settings
from hypothesis import strategies as st

from rigor_foundry.hub_evidence_bundle import (
    MAX_BUNDLE_BYTES,
    MAX_TRUST_BYTES,
    EvidenceBundle,
    EvidenceBundleError,
    HubKey,
    read_evidence_bundle,
    read_hub_trust,
)

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures/hub-settlement/settlement_v2_vectors.json").read_bytes()
)
Change = Callable[[dict[str, Any]], object]


@pytest.fixture(scope="module")
def signer() -> HubSigner:
    """Return the key of a hub that exists in this test alone."""
    return HubSigner()


def _read(document: object, signer: HubSigner) -> EvidenceBundle:
    """Read a document as a caller who trusts the signer."""
    return read_evidence_bundle(json.dumps(document).encode(), read_hub_trust(signer.trust()))


@pytest.mark.parametrize("vector", VECTORS["journals"], ids=lambda vector: str(vector["name"]))
def test_the_bundles_of_a_real_hub_are_read(vector: dict[str, Any]) -> None:
    """The rows, their places and the digest follow from the published page."""
    document = vector["bundle"]
    keys = read_hub_trust(json.dumps(VECTORS["trust"]).encode())
    read = read_evidence_bundle(json.dumps(document).encode(), keys)
    content = {name: value for name, value in document.items() if name != "signature"}
    assert read.digest == hashlib.sha256(compact(content)).hexdigest()
    assert read.scope == f"attempt:op-1:{vector['attempt_id']}"
    assert read.key_id == VECTORS["trust"]["keys"][0]["key_id"]
    events = [json.loads(entry["event_json"]) for entry in document["entries"]]
    assert [(row.seq, row.kind, row.payload) for row in read.rows] == [
        (event["seq"], event["kind"], event["payload"]) for event in events
    ]


def test_a_range_inside_a_longer_journal_is_read(signer: HubSigner) -> None:
    """The tree covers the whole journal, the entries only the end of it."""
    earlier: list[Row] = [("claim", {"task_id": str(number)}) for number in range(6)]
    read = _read(bundle([*earlier, *journal()], signer, first=7), signer)
    assert [row.seq for row in read.rows] == [7, 8, 9, 10, 11]


def test_members_outside_the_signature_do_not_change_the_digest(signer: HubSigner) -> None:
    """Anchors may be added later; an unknown member is signed and otherwise ignored."""
    document = bundle(journal(), signer)
    anchor = {"adapter": "rfc3161", "version": "1", "token": "AA=="}
    assert _read({**document, "anchor_refs": [anchor]}, signer) == _read(document, signer)
    more = _read(signer.signed({**document, "note": "x", "critical": ["scope"]}), signer)
    assert more.digest != _read(document, signer).digest
    assert more.rows == _read(document, signer).rows


def _set(*path: str | int, to: object) -> Change:
    """Return a change that sets one member somewhere in a document."""

    def change(document: dict[str, Any]) -> None:
        """Walk to the member and set it."""
        place: Any = document
        for name in path[:-1]:
            place = place[name]
        place[path[-1]] = to

    return change


def _first(**changes: object) -> Change:
    """Return a change of members of the first entry."""
    return lambda document: document["entries"][0].update(changes)


def _other_text(text: str) -> Change:
    """Return a change that puts another text and its own hash into the only entry."""

    def change(document: dict[str, Any]) -> None:
        """Make the tree of one leaf agree with the text."""
        leaf = hashlib.sha256(b"\x00" + text.encode()).hexdigest()
        document["entries"][0].update({"event_json": text, "leaf_hash": leaf})
        document["merkle_root"] = leaf

    return change


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (_set("contract", to="synapse.evidence-bundle.v2"), "the contract of the bundle is not"),
        (_set("profile", to="public"), "the profile of the bundle is not forensic"),
        (_set("level", to="authoritative"), "the level of the bundle is not full"),
        (_set("critical", to=["note"]), "needs a member that this reader does not know"),
        (_set("critical", to="scope"), "critical is no list"),
        (_set("critical", to=[1]), "a critical member is no text"),
        (_set("scope", to=1), "scope is no text"),
        (_set("from_seq", to=0), "from_seq is no integer from 1"),
        (_set("from_seq", to=True), "from_seq is no integer from 1"),
        (_set("to_seq", to=0), "to_seq is no integer from 1"),
        (_set("to_seq", to=6), "does not hold one entry for each place"),
        (_set("from_seq", to=2), "does not hold one entry for each place"),
        (_set("tree_size", to=4), "does not hold one entry for each place"),
        (_set("tree_size", to=0), "tree_size is no integer from 1"),
        (_set("tree_size", to=6), "the proof of a row is for another place"),
        (_set("merkle_root", to="A" * 64), "merkle_root is no SHA-256"),
        (_set("merkle_root", to="a" * 64), "a row is not in the tree of the bundle"),
        (_set("entries", to={}), "entries is no list"),
        (_set("entries", 0, to=[]), "an entry is no object with the members"),
        (lambda document: document["entries"][0].pop("ts_ms"), "an entry is no object with"),
        (lambda document: document["entries"].reverse(), "the entries of the bundle are not in"),
        (_first(stub=True), "a bundle of the level full withholds a row"),
        (_first(stub=0), "a bundle of the level full withholds a row"),
        (_first(ts_ms=-1), "ts_ms is no integer from 0"),
        (_first(seq=2), "the entries of the bundle are not in order"),
        (_first(seq="1"), "the seq of an entry is no integer from 1"),
        (_first(event_json=None), "event_json is no text"),
        (_first(event_json="{}"), "the content of a row has another hash"),
        (_first(leaf_hash="a" * 64), "the content of a row has another hash"),
        (_first(leaf_hash=7), "leaf_hash is no SHA-256"),
        (_first(kind="claim"), "a row names another place or kind than its entry"),
        (_first(proof=[]), "a proof is no object with the members"),
        (_set("entries", 0, "proof", "note", to=1), "a proof has unknown members"),
        (_set("entries", 0, "proof", "index", to=1), "is for another place in the tree"),
        (_set("entries", 0, "proof", "index", to=False), "index is no integer from 0"),
        (_set("entries", 0, "proof", "tree_size", to=8), "is for another place in the tree"),
        (_set("entries", 0, "proof", "path", to="ab"), "path is no list"),
        (_set("entries", 0, "proof", "path", to=["ab"]), "a hash of a proof is no SHA-256"),
        (_set("entries", 0, "proof", "path", to=[]), "the proof of a row is too short"),
        (
            lambda document: document["entries"][0]["proof"]["path"].append("a" * 64),
            "the proof of a row is too long",
        ),
        (
            lambda document: document["entries"][0]["proof"]["path"].reverse(),
            "a row is not in the tree of the bundle",
        ),
    ],
)
def test_a_document_that_breaks_the_contract_is_refused(
    signer: HubSigner, change: Change, message: str
) -> None:
    """The holder of the key signed it, and it is refused all the same."""
    document = bundle(journal(), signer)
    change(document)
    with pytest.raises(EvidenceBundleError, match=message):
        _read(signer.signed(document), signer)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("no json", "a row is no strict JSON document"),
        ('{"kind":"k","kind":"k","payload":{},"seq":1,"ts":1}', "a row is no strict JSON"),
        ('{"kind":"k","payload":{},"seq":1,"ts":NaN}', "a row is no strict JSON document"),
        ('{"kind":"k","payload":{},"seq":1}', "a row is no object with the members"),
        ('{"kind":"k","more":1,"payload":{},"seq":1,"ts":1}', "a row has unknown members"),
        ('{"kind":"k","payload":{},"seq":2,"ts":1}', "a row names another place or kind"),
        ('{"kind":"l","payload":{},"seq":1,"ts":1}', "a row names another place or kind"),
        ('{"kind":"k","payload":{},"seq":1.0,"ts":1}', "the seq of a row is no integer"),
    ],
)
def test_a_row_that_does_not_say_what_its_entry_says_is_refused(
    signer: HubSigner, text: str, message: str
) -> None:
    """The tree agrees with the text, so only the text itself can be wrong."""
    document = bundle([("k", {})], signer)
    _other_text(text)(document)
    with pytest.raises(EvidenceBundleError, match=message):
        _read(signer.signed(document), signer)


def test_a_kind_that_is_no_text_is_refused(signer: HubSigner) -> None:
    """The entry and its row agree on the number 7."""
    document = bundle([("k", {})], signer)
    _other_text('{"kind":7,"payload":{},"seq":1,"ts":1}')(document)
    document["entries"][0]["kind"] = 7
    with pytest.raises(EvidenceBundleError, match="kind is no text"):
        _read(signer.signed(document), signer)


@pytest.mark.parametrize(
    ("anchors", "message"),
    [
        ({}, "anchor_refs is no list"),
        ([{"adapter": "a", "version": "1"}], "an anchor is no object with the members"),
        ([{"adapter": "a", "version": "1", "token": "t", "x": "y"}], "an anchor has unknown"),
        ([{"adapter": "a", "version": 1, "token": "t"}], "a member of an anchor is no text"),
    ],
)
def test_an_anchor_of_another_form_is_refused(
    signer: HubSigner, anchors: object, message: str
) -> None:
    """No signature covers the anchors, so their form is all that can be checked."""
    with pytest.raises(EvidenceBundleError, match=message):
        _read({**bundle(journal(), signer), "anchor_refs": anchors}, signer)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ({"a": [1.0]}, "holds a floating point number"),
        ([{"a": -0.5}], "holds a floating point number"),
        (2**53, "the bundle has no canonical form"),
        ("\ud800", "the bundle has no canonical form"),
    ],
)
def test_a_document_without_a_canonical_form_is_refused(
    signer: HubSigner, value: object, message: str
) -> None:
    """The value stands in a member that the reader otherwise ignores."""
    with pytest.raises(EvidenceBundleError, match=message):
        _read({**bundle(journal(), signer), "note": value}, signer)


def test_a_document_that_is_no_strict_json_is_refused(signer: HubSigner) -> None:
    """A repeated member could show two readers two different bundles."""
    keys = read_hub_trust(signer.trust())
    text = json.dumps(bundle(journal(), signer))
    for data in (b"", b"[" * 200_000, text.replace("{", '{"scope": "x", ', 1).encode()):
        with pytest.raises(EvidenceBundleError, match="the bundle is no strict JSON document"):
            read_evidence_bundle(data, keys)
    with pytest.raises(EvidenceBundleError, match="the bundle is no object with the members"):
        read_evidence_bundle(b"[]", keys)
    with pytest.raises(EvidenceBundleError, match=f"larger than {MAX_BUNDLE_BYTES} bytes"):
        read_evidence_bundle(b" " * (MAX_BUNDLE_BYTES + 1), keys)


def test_the_largest_allowed_files_are_read(signer: HubSigner) -> None:
    """The limits are 64 MiB for a bundle and 1 MiB for a trust file, both included."""
    assert (MAX_BUNDLE_BYTES, MAX_TRUST_BYTES) == (67_108_864, 1_048_576)
    keys = read_hub_trust(signer.trust().ljust(MAX_TRUST_BYTES))
    document = bundle(journal(), signer)
    read = read_evidence_bundle(json.dumps(document).encode().ljust(MAX_BUNDLE_BYTES), keys)
    assert read == _read(document, signer)


def test_nothing_that_was_checked_can_be_changed_later(signer: HubSigner) -> None:
    """A key, a bundle and its rows are values, so what was verified stays what is judged."""
    (key,) = read_hub_trust(signer.trust())
    read = _read(bundle(journal(), signer), signer)
    changes: tuple[tuple[object, str], ...] = (
        (key, "public_key"),
        (read, "digest"),
        (read.rows[0], "payload"),
    )
    for value, field in changes:
        with pytest.raises(FrozenInstanceError):
            setattr(value, field, None)


def _halves(signer: HubSigner, document: dict[str, Any]) -> tuple[bytes, bytes]:
    """Return the two signatures of a document."""
    value = base64.urlsafe_b64decode(document["signature"]["value"])
    return value[:64], value[64:]


def test_both_signatures_have_to_verify(signer: HubSigner) -> None:
    """Neither half stands for the other, and neither may be left out or moved."""
    document, other = bundle(journal(), signer), HubSigner()
    ours, theirs = _halves(signer, document), _halves(other, bundle(journal(), other))
    content = {name: value for name, value in document.items() if name != "signature"}
    foreign = signer.signature(compact(content), domain=b"synapse.receipt.v1")
    for value, message in (
        (theirs[0] + ours[1], "does not verify"),
        (ours[0] + theirs[1], "does not verify"),
        (foreign, "does not verify"),
        (ours[0], "another length"),
        (ours[1] + ours[0], "does not verify"),
        (ours[0] + ours[1] + b"\x00", "another length"),
    ):
        signature = {**document["signature"], "value": base64url(value)}
        with pytest.raises(EvidenceBundleError, match=message):
            _read({**document, "signature": signature}, signer)
    with pytest.raises(EvidenceBundleError, match="does not verify"):
        _read({**document, "scope": "attempt:another:one"}, signer)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"suite": "ed25519"}, r"not signed with ed25519\+ml-dsa-65/v1"),
        ({"key_id": "0" * 16}, "a key that the reader does not trust"),
        ({"value": 1}, "the signature value is no text"),
        ({"value": "a"}, "the signature value is no URL-safe base64"),
        ({"value": "é"}, "the signature value is no URL-safe base64"),
        ({"value": "AA!AA"}, "the signature value is no URL-safe base64"),
        ({"value": "AA+A"}, "the signature value is no URL-safe base64"),
        ({"value": "AA/A"}, "the signature value is no URL-safe base64"),
        ({"value": "AB=="}, "the signature value is no canonical URL-safe base64"),
        ({"more": 1}, "the signature has unknown members"),
    ],
)
def test_a_signature_of_another_form_is_refused(
    signer: HubSigner, changes: dict[str, object], message: str
) -> None:
    """Every member of the signature object is checked."""
    document = bundle(journal(), signer)
    with pytest.raises(EvidenceBundleError, match=message):
        _read({**document, "signature": {**document["signature"], **changes}}, signer)


def test_the_standard_alphabet_is_not_url_safe(signer: HubSigner) -> None:
    """Two spellings of one signature would be two different files for one bundle."""
    document = bundle(journal(), signer)
    value = document["signature"]["value"].replace("-", "+").replace("_", "/")
    assert value != document["signature"]["value"]
    with pytest.raises(EvidenceBundleError, match="URL-safe base64"):
        _read({**document, "signature": {**document["signature"], "value": value}}, signer)


def test_the_key_that_signed_is_found_among_several(signer: HubSigner) -> None:
    """The file may name more keys, also of a suite that this reader never uses."""
    other = HubSigner()
    plain = {"key_id": "0" * 16, "public_key": "AA==", "suite": "ed25519"}
    keys = read_hub_trust(
        json.dumps(
            {
                "format": "synapse-signature-trust-v1",
                "keys": [plain, other.trusted(), signer.trusted()],
            }
        ).encode()
    )
    assert [key.key_id for key in keys] == [other.key_id, signer.key_id]
    read = read_evidence_bundle(json.dumps(bundle(journal(), signer)).encode(), keys)
    assert read.key_id == signer.key_id


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"format": "x", "keys": []}, "the trust file is not synapse-signature-trust-v1"),
        ({"keys": []}, "the trust file is no object with the members"),
        (
            {"format": "synapse-signature-trust-v1", "keys": [], "x": 1},
            "the trust file has unknown members",
        ),
        ({"format": "synapse-signature-trust-v1", "keys": {}}, "keys is no list"),
        ({"format": "synapse-signature-trust-v1", "keys": []}, "names no key of"),
        ({"format": "synapse-signature-trust-v1", "keys": [{}]}, "a trusted key is no object"),
    ],
)
def test_a_trust_file_of_another_form_is_refused(
    document: dict[str, object], message: str
) -> None:
    """A reader that trusts nothing says so before it reads a bundle."""
    with pytest.raises(EvidenceBundleError, match=message):
        read_hub_trust(json.dumps(document).encode())


def test_a_trusted_key_is_the_one_that_its_name_says(signer: HubSigner) -> None:
    """A changed name, a shortened key and a file without an end are refused."""
    for changes, message in (
        ({"key_id": "0" * 16}, "is not the one that its key_id names"),
        ({"public_key": base64url(signer.public_key[:-1])}, "has another length"),
    ):
        keys = [{**signer.trusted(), **changes}]
        document = {"format": "synapse-signature-trust-v1", "keys": keys}
        with pytest.raises(EvidenceBundleError, match=message):
            read_hub_trust(json.dumps(document).encode())
    with pytest.raises(EvidenceBundleError, match=f"larger than {MAX_TRUST_BYTES} bytes"):
        read_hub_trust(b" " * (MAX_TRUST_BYTES + 1))
    assert HubKey(signer.public_key).key_id == signer.key_id


@settings(deadline=None)  # Two signatures for each example take longer on a busy machine.
@given(size=st.integers(1, 40), data=st.data())
def test_every_place_of_a_tree_of_any_size_is_proved(size: int, data: st.DataObject) -> None:
    """A tree built by the recursive definition is accepted, and no other neighbour."""
    index = data.draw(st.integers(0, size - 1))
    rows: list[Row] = [("k", {"n": number}) for number in range(size)]
    signer = _SIGNER
    document = bundle(rows, signer, first=index + 1)
    assert len(_read(document, signer).rows) == size - index
    path = document["entries"][0]["proof"]["path"]
    if path:
        place = data.draw(st.integers(0, len(path) - 1))
        path[place] = hashlib.sha256(bytes.fromhex(path[place])).hexdigest()
        with pytest.raises(EvidenceBundleError, match="a row is not in the tree"):
            _read(signer.signed(document), signer)


_SIGNER = HubSigner()


def test_the_tree_of_the_helper_is_the_one_of_rfc_6962() -> None:
    """Three leaves split into two and one, so the helper is no second opinion alone."""
    one, two, three = (hashlib.sha256(bytes([number])).digest() for number in range(3))
    pair = hashlib.sha256(b"\x01" + one + two).digest()
    assert tree_root([one, two, three]) == hashlib.sha256(b"\x01" + pair + three).digest()
    assert tree_path([one, two, three], 2) == [pair]
    assert tree_path([one, two, three], 0) == [two, three]
