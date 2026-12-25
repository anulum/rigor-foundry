# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — hybrid-signed statement envelopes
"""Sign one in-toto statement as a DSSE envelope of the domain ``gotm.hybrid-dsse.v1``.

Both halves of the hybrid pair sign the same message: the domain, a zero byte, the full
stem of the signer's ``gotm-key-bundle.v1``, a zero byte and the DSSE pre-authentication
encoding of the statement. The ML-DSA-65 signature also carries the domain as its
context. The Ed25519 signature comes first. An envelope that has lost one signature
fails under this rule, and so does each signature under plain DSSE.
"""

from __future__ import annotations

import base64

from .jcs import canonical_json_bytes
from .plan_admission import MEDIA_TYPE, ML_DSA_CONTEXT, GateKey, dsse_pae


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


def sign_hybrid_envelope(statement: bytes, key: GateKey) -> bytes:
    """Return the envelope of one statement, signed by both halves of a hybrid pair.

    Parameters
    ----------
    statement : bytes
        The exact in-toto statement.
    key : GateKey
        The operator's ``rigor_gate`` hybrid pair.

    Returns
    -------
    bytes
        The DSSE envelope as RFC 8785 bytes, with no trailing newline.
    """
    stem = key.stem()
    message = hybrid_dsse_message(stem, MEDIA_TYPE, statement)
    signatures = (
        ("ed25519", key.ed25519.sign(message)),
        ("ml-dsa-65", key.ml_dsa_65.sign(message, context=ML_DSA_CONTEXT)),
    )
    return canonical_json_bytes(
        {
            "payloadType": MEDIA_TYPE,
            "payload": base64.b64encode(statement).decode("ascii"),
            "signatures": [
                {"keyid": f"{stem}:{name}", "sig": base64.b64encode(value).decode("ascii")}
                for name, value in signatures
            ],
        }
    )
