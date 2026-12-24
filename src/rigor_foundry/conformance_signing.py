# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — conformance statement signing
"""Sign the conformance statement of one release with the operator's gate keys.

The statement is the ``conformance.intoto.json`` that the addendum generator stages.
It is signed as it stands, byte for byte, and only when it binds the other five
staged files, names the repository and the commit the operator named, and is not a
rehearsal.

The result is a DSSE envelope of the domain ``gotm.hybrid-dsse.v1``. Both halves of
the hybrid pair sign the same message: the domain, a zero byte, the full stem of the
signer's ``gotm-key-bundle.v1``, a zero byte and the DSSE pre-authentication encoding
of the statement. The ML-DSA-65 signature also carries the domain as its context. The
Ed25519 signature comes first. An envelope that has lost one signature fails under
this rule, and so does each signature under plain DSSE.

A signature grants nothing. The release host checks the certificate chain, the
revocation list and the time from its own trust records.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from .conformance import OUTPUTS, PREDICATE, STATEMENT, digest
from .jcs import canonical_json_bytes, load_json_document
from .plan_admission import MEDIA_TYPE, ML_DSA_CONTEXT, STATEMENT_TYPE, GateKey, dsse_pae

_FIELDS: Final = frozenset({"_type", "predicateType", "subject", "predicate"})


@dataclass(frozen=True)
class SignedConformance:
    """One signed conformance statement.

    Attributes
    ----------
    envelope : bytes
        The DSSE envelope as RFC 8785 bytes, with no trailing newline.
    envelope_sha256 : str
        ``sha256(envelope)``.
    statement_sha256 : str
        ``sha256`` of the signed statement, the digest a release decision pins.
    signer_key_id : str
        The full key stem of the signing pair.
    key_bundle : dict[str, object]
        The signing pair's public ``gotm-key-bundle.v1``.
    """

    envelope: bytes
    envelope_sha256: str
    statement_sha256: str
    signer_key_id: str
    key_bundle: dict[str, object]


def hybrid_dsse_message(stem: str, payload_type: str, payload: bytes) -> bytes:
    """Return the message both signatures of a ``gotm.hybrid-dsse.v1`` envelope sign.

    Parameters
    ----------
    stem : str
        The full key stem of the signing pair.
    payload_type : str
        The media type of the payload.
    payload : bytes
        The exact payload.

    Returns
    -------
    bytes
        The domain, the stem and the DSSE pre-authentication encoding, separated by
        zero bytes.
    """
    return b"\x00".join((ML_DSA_CONTEXT, stem.encode("utf-8"), dsse_pae(payload_type, payload)))


def release_statement(staged: Mapping[str, bytes], *, repository: str, revision: str) -> bytes:
    """Return the statement of one staged release, or refuse it.

    Parameters
    ----------
    staged : Mapping[str, bytes]
        The six staged files, by name.
    repository : str
        The repository the operator means, as ``owner/name``.
    revision : str
        The full commit ID the operator means.

    Returns
    -------
    bytes
        The exact bytes of ``conformance.intoto.json``.

    Raises
    ------
    ValueError
        If a file is missing or not one of the six, or the statement is not canonical
        JSON, has another form, does not bind the five files, describes another
        repository or commit, or is a rehearsal.
    """
    if set(staged) != set(OUTPUTS):
        raise ValueError(f"a staged release holds exactly these files: {', '.join(OUTPUTS)}")
    payload = staged[STATEMENT]
    document = load_json_document(payload, label="conformance statement")
    if not isinstance(document, dict) or set(document) != _FIELDS:
        raise ValueError("the conformance statement has missing or unknown fields")
    if canonical_json_bytes(document) != payload:
        raise ValueError("the conformance statement is not canonical JSON")
    if (document["_type"], document["predicateType"]) != (STATEMENT_TYPE, PREDICATE):
        raise ValueError("the file is not a conformance statement")
    bound = [
        {"name": name, "digest": {"sha256": digest(staged[name])}}
        for name in sorted(OUTPUTS)
        if name != STATEMENT
    ]
    if document["subject"] != bound:
        raise ValueError("the conformance statement does not bind the staged files")
    predicate = document["predicate"]
    if not isinstance(predicate, dict):
        raise ValueError("the conformance statement has no predicate object")
    if predicate.get("rehearsal") is not False:
        raise ValueError("a rehearsal cannot be signed")
    if predicate.get("repository") != repository or predicate.get("revision") != revision:
        raise ValueError("the conformance statement describes another repository or commit")
    return payload


def sign_conformance(
    staged: Mapping[str, bytes], key: GateKey, *, repository: str, revision: str
) -> SignedConformance:
    """Sign the conformance statement of one staged release.

    Parameters
    ----------
    staged : Mapping[str, bytes]
        The six staged files, by name.
    key : GateKey
        The operator's ``rigor_gate`` hybrid pair.
    repository : str
        The repository the operator means, as ``owner/name``.
    revision : str
        The full commit ID the operator means.

    Returns
    -------
    SignedConformance
        The canonical envelope, its digest, and the signer's public identity.
    """
    payload = release_statement(staged, repository=repository, revision=revision)
    stem = key.stem()
    message = hybrid_dsse_message(stem, MEDIA_TYPE, payload)
    signatures = (
        ("ed25519", key.ed25519.sign(message)),
        ("ml-dsa-65", key.ml_dsa_65.sign(message, context=ML_DSA_CONTEXT)),
    )
    envelope = canonical_json_bytes(
        {
            "payloadType": MEDIA_TYPE,
            "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [
                {"keyid": f"{stem}:{name}", "sig": base64.b64encode(value).decode("ascii")}
                for name, value in signatures
            ],
        }
    )
    return SignedConformance(
        envelope=envelope,
        envelope_sha256=hashlib.sha256(envelope).hexdigest(),
        statement_sha256=digest(payload),
        signer_key_id=stem,
        key_bundle=key.bundle(),
    )
