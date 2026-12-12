# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — release evidence tests
"""Exercise statement and surface agreement independently of signing infrastructure."""

import json
from typing import Any

import pytest

from rigor_foundry.conformance import STATEMENT, Claim, check_statement, render, verify_release

LOGO = b'<p align="center">\r\n<a>\r\n<img src="protoscience_logo.png">\r\n'
META: dict[str, Any] = {
    "repository": "example/example",
    "version": "1.0.0",
    "date": "2026-12-12",
    "revision": "a" * 40,
    "lock_digest": "b" * 64,
    "receipts": ["c" * 64],
    "license": "LicenseRef-Example",
    "annotations": {"1": "LicenseRef-Example"},
    "regulatory": "Pending determination.",
}


def reject_unsigned(envelope: bytes) -> tuple[str, bytes]:
    """Refuse all envelopes without a trust root."""
    raise PermissionError("no trust root")


def test_consistency() -> None:
    """Any byte change or missing attestation must block the release."""
    rows = [
        Claim(name, status, "example.md", name.lower())
        for name, status in (
            ("One", "certified"),
            ("Two", "aligned"),
            ("Three", "implements"),
            ("Four", "planned"),
        )
    ]
    files = render(META, LOGO, rows, [])
    assert render(META, files["README.md"], rows, []) == files
    assert b"Four" not in files["README.md"]
    assert b"AGPL" not in files["COMPLIANCE.md"]
    assert json.loads(files["software.jsonld"])["dct:conformsTo"] == ["One"]
    for name, data in files.items():
        with pytest.raises(ValueError, match="VAL-30"):
            verify_release(
                files, {**files, name: data + b" "}, b"unsigned", verify_hybrid=reject_unsigned
            )
    with pytest.raises(ValueError):
        verify_release(files, files, b"", verify_hybrid=reject_unsigned)
    with pytest.raises(PermissionError):
        verify_release(files, files, b"unsigned", verify_hybrid=reject_unsigned)
    payload = files[STATEMENT]
    media = "application/vnd.in-toto+json"
    check_statement(payload, media, payload)
    with pytest.raises(ValueError):
        check_statement(payload, media, payload + b" ")
    with pytest.raises(ValueError):
        check_statement(payload, "text/plain", payload)


@pytest.mark.parametrize(
    "original", [b"", LOGO + LOGO, b"## Standards\nManual\n" + LOGO, LOGO + b"## Standards\n"]
)
def test_brand_preservation(original: bytes) -> None:
    """Do not guess at ambiguous placement or remove manual prose."""
    with pytest.raises(ValueError):
        render(META, original, [], [])


def test_topic_limit() -> None:
    """Require editorial resolution instead of silent truncation."""
    with pytest.raises(ValueError, match="topics"):
        render(
            META, LOGO, [], [Claim(str(i), "enforced in CI", "checks", str(i)) for i in range(21)]
        )


def test_manual_content() -> None:
    """Preserve handwritten material between generated content and the brand."""
    original = render(META, LOGO, [], [])["README.md"]
    for marker in (b"## Standards", LOGO):
        with pytest.raises(ValueError):
            render(META, original.replace(marker, b"Manual text\n" + marker), [], [])
