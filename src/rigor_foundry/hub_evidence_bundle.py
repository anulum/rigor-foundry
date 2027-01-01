# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — reader of a hub's signed evidence bundle
"""Read the rows of one ``synapse.evidence-bundle.v1`` document and check it offline.

The reader follows the published page of that contract and shares no code with the hub.
It takes the profile ``forensic`` at the level ``full``, signed with the suite
``ed25519+ml-dsa-65/v1`` by a key that the caller already trusts. Every other bundle is
refused: a judgement needs the content of the rows, and it needs both signatures.

A bundle that was read shows that the holder of the key signed exactly these rows and
that the range has no gap. It does not show that the rows are true, or that they come
from the journal that the caller has in mind.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass
from typing import Final, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

from .jcs import CanonicalJsonError, canonical_json_bytes, load_json_document
from .model_primitives import require_digest

CONTRACT: Final = "synapse.evidence-bundle.v1"
PROFILE: Final = "forensic"
LEVEL: Final = "full"
SUITE: Final = "ed25519+ml-dsa-65/v1"
TRUST_FORMAT: Final = "synapse-signature-trust-v1"
MAX_BUNDLE_BYTES: Final = 64 * 1024 * 1024
MAX_TRUST_BYTES: Final = 1024 * 1024
_ED25519_KEY_BYTES: Final = 32
_ED25519_SIGNATURE_BYTES: Final = 64
_ML_DSA_65_KEY_BYTES: Final = 1952
_ML_DSA_65_SIGNATURE_BYTES: Final = 3309
_REQUIRED: Final = frozenset(
    {
        "contract",
        "profile",
        "scope",
        "level",
        "from_seq",
        "to_seq",
        "tree_size",
        "merkle_root",
        "entries",
        "signature",
    }
)
_UNSIGNED: Final = frozenset({"signature", "anchor_refs"})
_UNDERSTOOD: Final = _REQUIRED | {"cell_id", "anchor_refs", "critical"}
_ANCHOR: Final = frozenset({"adapter", "version", "token"})


class EvidenceBundleError(ValueError):
    """A bundle or a trust file that this reader refuses."""


@dataclass(frozen=True)
class HubKey:
    """One public key of the suite ``ed25519+ml-dsa-65/v1`` that the caller trusts.

    Attributes
    ----------
    public_key : bytes
        The Ed25519 key, 32 bytes, and then the ML-DSA-65 key, 1952 bytes.
    """

    public_key: bytes

    def __post_init__(self) -> None:
        """Refuse a key of another length."""
        if len(self.public_key) != _ED25519_KEY_BYTES + _ML_DSA_65_KEY_BYTES:
            raise EvidenceBundleError(f"a public key of {SUITE} has another length")

    @property
    def key_id(self) -> str:
        """Return the short name of the key, 16 digits of its SHA-256."""
        return hashlib.sha256(self.public_key).hexdigest()[:16]

    def verify(self, message: bytes, signature: bytes) -> None:
        """Check both signatures over one message of the bundle's domain.

        Parameters
        ----------
        message : bytes
            The exact signed message.
        signature : bytes
            The Ed25519 signature and then the ML-DSA-65 signature.

        Raises
        ------
        EvidenceBundleError
            If the signature has another length, or if one of the two does not verify.
        """
        if len(signature) != _ED25519_SIGNATURE_BYTES + _ML_DSA_65_SIGNATURE_BYTES:
            raise EvidenceBundleError(f"a signature of {SUITE} has another length")
        domain = CONTRACT.encode("ascii")
        preimage = b"\x00".join(
            (b"SYNAPSE-COMPOSITE-SIG-v1", SUITE.encode("ascii"), domain, message)
        )
        first = Ed25519PublicKey.from_public_bytes(self.public_key[:_ED25519_KEY_BYTES])
        second = MLDSA65PublicKey.from_public_bytes(self.public_key[_ED25519_KEY_BYTES:])
        try:
            first.verify(signature[:_ED25519_SIGNATURE_BYTES], preimage)
            second.verify(signature[_ED25519_SIGNATURE_BYTES:], preimage, context=domain)
        except InvalidSignature as exc:
            raise EvidenceBundleError("the signature of the bundle does not verify") from exc


@dataclass(frozen=True)
class JournalRow:
    """One row of the hub's journal, as the bundle carries it.

    Attributes
    ----------
    seq : int
        The place of the row in the journal.
    kind : str
        The kind of the row.
    payload : object
        The content of the row, as parsed JSON.
    """

    seq: int
    kind: str
    payload: object


@dataclass(frozen=True)
class EvidenceBundle:
    """A bundle whose signature, range and hash tree were checked.

    Attributes
    ----------
    digest : str
        The ``bundle_digest`` of the contract: SHA-256 of the signed message.
    scope : str
        The label that the exporter chose. It proves nothing about the rows.
    key_id : str
        The short name of the trusted key that signed.
    rows : tuple[JournalRow, ...]
        Every row of the range, in the order of the journal.
    """

    digest: str
    scope: str
    key_id: str
    rows: tuple[JournalRow, ...]


def _object(value: object, names: frozenset[str], label: str) -> dict[str, object]:
    """Return a JSON object that has at least these members."""
    if not isinstance(value, dict) or not names <= set(value):
        raise EvidenceBundleError(f"{label} is no object with the members {sorted(names)}")
    return cast(dict[str, object], value)


def _exact(value: object, names: frozenset[str], label: str) -> dict[str, object]:
    """Return a JSON object that has exactly these members."""
    document = _object(value, names, label)
    if set(document) != names:
        raise EvidenceBundleError(f"{label} has unknown members")
    return document


def _count(value: object, label: str, minimum: int) -> int:
    """Return an exact integer that is not smaller than ``minimum``."""
    if type(value) is not int or value < minimum:
        raise EvidenceBundleError(f"{label} is no integer from {minimum}")
    return value


def _text(value: object, label: str) -> str:
    """Return a text."""
    if not isinstance(value, str):
        raise EvidenceBundleError(f"{label} is no text")
    return value


def _list(value: object, label: str) -> list[object]:
    """Return a JSON list."""
    if not isinstance(value, list):
        raise EvidenceBundleError(f"{label} is no list")
    return value


def _hash(value: object, label: str) -> bytes:
    """Return the 32 bytes that 64 lower-case hexadecimal digits write."""
    try:
        return bytes.fromhex(require_digest(value, label))
    except ValueError as exc:
        raise EvidenceBundleError(f"{label} is no SHA-256") from exc


def _base64url(value: object, label: str) -> bytes:
    """Return the bytes of one canonical URL-safe base64 text with its padding."""
    text = _text(value, label)
    if "+" in text or "/" in text:  # Python up to 3.15 still decodes them
        raise EvidenceBundleError(f"{label} is no URL-safe base64")
    try:
        data = base64.b64decode(text, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceBundleError(f"{label} is no URL-safe base64") from exc
    if base64.urlsafe_b64encode(data).decode("ascii") != text:
        raise EvidenceBundleError(f"{label} is no canonical URL-safe base64")
    return data


def _load(data: bytes, label: str, limit: int) -> object:
    """Parse one strict JSON document that is not larger than ``limit`` bytes."""
    if len(data) > limit:
        raise EvidenceBundleError(f"{label} is larger than {limit} bytes")
    try:
        return load_json_document(data, label=label)
    except ValueError as exc:
        raise EvidenceBundleError(f"{label} is no strict JSON document") from exc


def read_hub_trust(data: bytes) -> tuple[HubKey, ...]:
    """Return the keys of the hybrid suite that one trust file names.

    Parameters
    ----------
    data : bytes
        A ``synapse-signature-trust-v1`` document, which the caller got from the
        operator of the hub and not from the sender of a bundle.

    Returns
    -------
    tuple[HubKey, ...]
        The keys of ``ed25519+ml-dsa-65/v1``, in the order of the file. Keys of
        another suite are left out, because this reader never uses one.

    Raises
    ------
    EvidenceBundleError
        If the file is no such document, if a key is not the one that its ``key_id``
        names, or if no key of the hybrid suite is left.
    """
    document = _exact(
        _load(data, "the trust file", MAX_TRUST_BYTES),
        frozenset({"format", "keys"}),
        "the trust file",
    )
    if document["format"] != TRUST_FORMAT:
        raise EvidenceBundleError(f"the trust file is not {TRUST_FORMAT}")
    keys: list[HubKey] = []
    for item in _list(document["keys"], "keys"):
        entry = _exact(item, frozenset({"key_id", "public_key", "suite"}), "a trusted key")
        if entry["suite"] != SUITE:
            continue
        key = HubKey(_base64url(entry["public_key"], "public_key"))
        if key.key_id != entry["key_id"]:
            raise EvidenceBundleError("a trusted key is not the one that its key_id names")
        keys.append(key)
    if not keys:
        raise EvidenceBundleError(f"the trust file names no key of {SUITE}")
    return tuple(keys)


def _refuse_fractions(value: object) -> None:
    """Refuse a floating point number anywhere in a document of bounded depth."""
    if isinstance(value, float):
        raise EvidenceBundleError("the bundle holds a floating point number")
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            _refuse_fractions(item)


def _signed_message(document: dict[str, object]) -> bytes:
    """Return the message that the exporter signed, after checks on the whole document."""
    try:
        canonical_json_bytes(document)
    except CanonicalJsonError as exc:
        raise EvidenceBundleError("the bundle has no canonical form") from exc
    _refuse_fractions(document)
    return canonical_json_bytes(
        {name: value for name, value in document.items() if name not in _UNSIGNED}
    )


def _check_form(document: dict[str, object]) -> None:
    """Refuse another contract, profile or level, and what this reader does not know."""
    for name, expected in (("contract", CONTRACT), ("profile", PROFILE), ("level", LEVEL)):
        if document[name] != expected:
            raise EvidenceBundleError(f"the {name} of the bundle is not {expected}")
    for member in _list(document.get("critical", []), "critical"):
        if _text(member, "a critical member") not in _UNDERSTOOD:
            raise EvidenceBundleError("the bundle needs a member that this reader does not know")
    for anchor in _list(document.get("anchor_refs", []), "anchor_refs"):
        for value in _exact(anchor, _ANCHOR, "an anchor").values():
            _text(value, "a member of an anchor")


def _check_signature(
    document: dict[str, object], message: bytes, keys: tuple[HubKey, ...]
) -> HubKey:
    """Return the trusted key that signed the message."""
    signature = _exact(
        document["signature"], frozenset({"suite", "key_id", "value"}), "the signature"
    )
    if signature["suite"] != SUITE:
        raise EvidenceBundleError(f"the bundle is not signed with {SUITE}")
    for key in keys:
        if key.key_id == signature["key_id"]:
            key.verify(message, _base64url(signature["value"], "the signature value"))
            return key
    raise EvidenceBundleError("the bundle is signed by a key that the reader does not trust")


def _tree_root(leaf: bytes, index: int, size: int, path: list[bytes]) -> bytes:
    """Return the root of the RFC 6962 tree in which the leaf has this path."""
    left_siblings: list[bool] = []
    for _ in path:
        if size == 1:
            raise EvidenceBundleError("the proof of a row is too long")
        split = 1 << ((size - 1).bit_length() - 1)
        left_siblings.append(index >= split)
        index, size = (index - split, size - split) if index >= split else (index, split)
    if size != 1:
        raise EvidenceBundleError("the proof of a row is too short")
    node = leaf
    for sibling in path:
        pair = sibling + node if left_siblings.pop() else node + sibling
        node = hashlib.sha256(b"\x01" + pair).digest()
    return node


def _check_place(entry: dict[str, object], index: int, size: int, root: bytes) -> str:
    """Return the text of one row after checking its hash and its place in the tree."""
    text = _text(entry["event_json"], "event_json")
    leaf = hashlib.sha256(b"\x00" + text.encode("utf-8")).digest()
    if leaf != _hash(entry["leaf_hash"], "leaf_hash"):
        raise EvidenceBundleError("the content of a row has another hash")
    proof = _exact(entry["proof"], frozenset({"index", "tree_size", "path"}), "a proof")
    place = (_count(proof["index"], "index", 0), _count(proof["tree_size"], "tree_size", 1))
    if place != (index, size):
        raise EvidenceBundleError("the proof of a row is for another place in the tree")
    path = [_hash(item, "a hash of a proof") for item in _list(proof["path"], "path")]
    if _tree_root(leaf, index, size, path) != root:
        raise EvidenceBundleError("a row is not in the tree of the bundle")
    return text


def _row(text: str, seq: int, kind: object) -> JournalRow:
    """Return one row, whose text has to name the same place and kind as its entry."""
    event = _exact(
        _load(text.encode("utf-8"), "a row", MAX_BUNDLE_BYTES),
        frozenset({"kind", "payload", "seq", "ts"}),
        "a row",
    )
    if (_count(event["seq"], "the seq of a row", 1), event["kind"]) != (seq, kind):
        raise EvidenceBundleError("a row names another place or kind than its entry")
    return JournalRow(seq=seq, kind=_text(kind, "kind"), payload=event["payload"])


def _rows(document: dict[str, object]) -> tuple[JournalRow, ...]:
    """Return the rows of the range, which has no gap and ends where the tree ends."""
    first = _count(document["from_seq"], "from_seq", 1)
    last = _count(document["to_seq"], "to_seq", first)
    size = _count(document["tree_size"], "tree_size", 1)
    root = _hash(document["merkle_root"], "merkle_root")
    entries = _list(document["entries"], "entries")
    if len(entries) != last - first + 1 or len(entries) > size:
        raise EvidenceBundleError("the bundle does not hold one entry for each place")
    names = frozenset({"seq", "ts_ms", "kind", "stub", "leaf_hash", "proof", "event_json"})
    rows = []
    for offset, item in enumerate(entries):
        entry = _object(item, names, "an entry")
        if entry["stub"] is not False:
            raise EvidenceBundleError(f"a bundle of the level {LEVEL} withholds a row")
        _count(entry["ts_ms"], "ts_ms", 0)
        if _count(entry["seq"], "the seq of an entry", 1) != first + offset:
            raise EvidenceBundleError("the entries of the bundle are not in order")
        text = _check_place(entry, size - len(entries) + offset, size, root)
        rows.append(_row(text, first + offset, entry["kind"]))
    return tuple(rows)


def read_evidence_bundle(data: bytes, keys: tuple[HubKey, ...]) -> EvidenceBundle:
    """Check one bundle and return its rows.

    Parameters
    ----------
    data : bytes
        The exact bytes of the bundle.
    keys : tuple[HubKey, ...]
        The keys that the caller trusts for this hub.

    Returns
    -------
    EvidenceBundle
        The rows and the digest of the bundle.

    Notes
    -----
    Everything that is refused raises ``EvidenceBundleError``: a document larger than
    64 MiB, one that is no strict JSON or has no canonical form, another contract,
    profile, level or suite, a key that is not trusted, a wrong signature, a gap in the
    range, and a row whose content or place does not agree with the tree. The external
    anchors are checked for their form only.
    """
    document = _object(_load(data, "the bundle", MAX_BUNDLE_BYTES), _REQUIRED, "the bundle")
    message = _signed_message(document)
    _check_form(document)
    key = _check_signature(document, message, keys)
    return EvidenceBundle(
        digest=hashlib.sha256(message).hexdigest(),
        scope=_text(document["scope"], "scope"),
        key_id=key.key_id,
        rows=_rows(document),
    )
