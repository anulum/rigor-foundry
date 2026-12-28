# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — conformance signing tests
"""Run ``rigor conformance-sign`` on real key files and really generated release files."""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from rigor_foundry.cli import main
from rigor_foundry.conformance import (
    OUTPUTS,
    STATEMENT,
    Claim,
    ConformanceInputs,
    ConformanceMetadata,
    encode,
    render_inputs,
    verify_release,
)
from rigor_foundry.conformance_signing import sign_conformance
from rigor_foundry.hybrid_envelope import hybrid_dsse_message
from rigor_foundry.plan_admission import GateKey

REPOSITORY = "example/example"
REVISION = "a" * 40
MEDIA = "application/vnd.in-toto+json"
DOMAIN = b"gotm.hybrid-dsse.v1"
README = b'<p align="center">\n<a>\n<img src="protoscience_logo.png">\n'


def release(*, rehearsal: bool = False) -> dict[str, bytes]:
    """Return the six files the generator makes of one small declaration."""
    metadata = ConformanceMetadata.from_mapping(
        {
            "annotations": {"1": "Apache-2.0"},
            "date": "2026-12-23",
            "files": {"README.md": "d" * 64},
            "input_sha256": "e" * 64,
            "license": "Apache-2.0",
            "lock_digest": "b" * 64,
            "project": "example",
            "receipts": ["c" * 64],
            "regulatory": "Pending determination.",
            "rehearsal": rehearsal,
            "repository": REPOSITORY,
            "revision": REVISION,
            "targets": {"SLSA level 3": "open"},
            "version": "1.0.0",
            "visibility": "public",
        }
    )
    standards = (Claim("Norm für Prüfungen", "implements", "example.md", "tests"),)
    return render_inputs(ConformanceInputs(metadata, README, standards, ()))


def pem(key: Ed25519PrivateKey | MLDSA65PrivateKey, path: Path) -> Path:
    """Write one unencrypted PKCS #8 PEM key file that only its owner can read."""
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return path


def verified(envelope: bytes, key: GateKey) -> tuple[str, bytes]:
    """Check both signatures from the public keys alone, as a release host does."""
    document = json.loads(envelope)
    payload = base64.b64decode(document["payload"], validate=True)
    media = document["payloadType"]
    pae = b"DSSEv1 %d %s %d %s" % (len(media), media.encode(), len(payload), payload)
    message = DOMAIN + b"\0" + key.stem().encode() + b"\0" + pae
    names = [row["keyid"] for row in document["signatures"]]
    if names != [f"{key.stem()}:ed25519", f"{key.stem()}:ml-dsa-65"]:
        raise ValueError("both signatures are required")
    classical, post_quantum = (
        base64.b64decode(row["sig"], validate=True) for row in document["signatures"]
    )
    key.ed25519.public_key().verify(classical, message)
    key.ml_dsa_65.public_key().verify(post_quantum, message, context=DOMAIN)
    return media, payload


class Operator:
    """One operator's real key files and one staged release in a temporary directory."""

    def __init__(self, root: Path) -> None:
        self.key = GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 1)
        self.ed25519 = pem(self.key.ed25519, root / "ed25519.key.pem")
        self.ml_dsa = pem(self.key.ml_dsa_65, root / "ml-dsa-65.key.pem")
        self.staged = root / "staged"
        self.staged.mkdir()
        self.stage(release())
        self.out = root / "conformance.intoto.json.dsse"

    def stage(self, files: dict[str, bytes]) -> None:
        """Write the given files into the staged directory."""
        for name, data in files.items():
            (self.staged / name).write_bytes(data)

    def argv(self, *extra: str) -> list[str]:
        """Return a complete command line, then ``extra``."""
        return [
            "conformance-sign",
            "--staged",
            str(self.staged),
            "--repository",
            REPOSITORY,
            "--revision",
            REVISION,
            "--ed25519-key",
            str(self.ed25519),
            "--ml-dsa-65-key",
            str(self.ml_dsa),
            "--key-epoch",
            "1",
            "--out",
            str(self.out),
            *extra,
        ]


@pytest.fixture
def operator(tmp_path: Path) -> Operator:
    """Return fresh, untrusted operator material and a staged release."""
    return Operator(tmp_path)


def test_the_signed_release_passes_the_release_verification(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The envelope carries the staged statement, and a second run never overwrites it."""
    assert main(operator.argv()) == 0
    summary = json.loads(capsys.readouterr().out)
    envelope = operator.out.read_bytes()
    files = release()
    assert summary == {
        "envelope": str(operator.out),
        "envelope_sha256": hashlib.sha256(envelope).hexdigest(),
        "key_bundle": operator.key.bundle(),
        "repository": REPOSITORY,
        "revision": REVISION,
        "signer_key_id": operator.key.stem(),
        "statement_sha256": hashlib.sha256(files[STATEMENT]).hexdigest(),
    }
    staged = {name: (operator.staged / name).read_bytes() for name in OUTPUTS}
    verify_release(
        files, staged, envelope, verify_hybrid=lambda data: verified(data, operator.key)
    )
    assert main(operator.argv()) == 2
    assert "output path already exists" in capsys.readouterr().err
    assert operator.out.read_bytes() == envelope


def test_one_signature_alone_verifies_nowhere(operator: Operator) -> None:
    """A stripped envelope fails here, and its Ed25519 signature fails under plain DSSE."""
    files = release()
    signed = sign_conformance(files, operator.key, repository=REPOSITORY, revision=REVISION)
    document = json.loads(signed.envelope)
    payload = files[STATEMENT]
    pae = b"DSSEv1 %d %s %d %s" % (len(MEDIA), MEDIA.encode(), len(payload), payload)
    signature = base64.b64decode(document["signatures"][0]["sig"], validate=True)
    with pytest.raises(InvalidSignature):
        operator.key.ed25519.public_key().verify(signature, pae)
    del document["signatures"][1]
    with pytest.raises(ValueError, match="both signatures are required"):
        verified(json.dumps(document).encode(), operator.key)


def test_the_message_is_the_written_one() -> None:
    """Domain, stem and pre-authentication encoding are separated by zero bytes."""
    assert (
        hybrid_dsse_message("gotm:key:rigor_gate:e1:00", "text/plain", b"hello")
        == b"gotm.hybrid-dsse.v1\x00gotm:key:rigor_gate:e1:00\x00DSSEv1 10 text/plain 5 hello"
    )


def test_a_rehearsal_is_never_signed(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The key does not touch the output of a lock without a production signature."""
    operator.stage(release(rehearsal=True))
    assert main(operator.argv()) == 2
    assert "a rehearsal cannot be signed" in capsys.readouterr().err
    assert not operator.out.exists()


@pytest.mark.parametrize("name", sorted(OUTPUTS))
def test_a_missing_or_changed_file_is_refused(
    operator: Operator, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    """Every one of the six files has to be there and unchanged."""
    path = operator.staged / name
    data = path.read_bytes()
    path.write_bytes(data + b" ")
    assert main(operator.argv()) == 2
    expected = "is not canonical JSON" if name == STATEMENT else "does not bind the staged files"
    assert expected in capsys.readouterr().err
    path.unlink()
    assert main(operator.argv()) == 2
    assert f"staged file {name}" in capsys.readouterr().err
    assert not operator.out.exists()


def test_only_the_six_files_are_a_release(operator: Operator) -> None:
    """A caller cannot leave a file out or add one that the statement does not know."""
    files = release()
    for wrong in (
        {name: data for name, data in files.items() if name != "README.md"},
        {**files, "NOTES.md": b""},
    ):
        with pytest.raises(ValueError, match=r"holds exactly these files: COMPLIANCE\.md, "):
            sign_conformance(wrong, operator.key, repository=REPOSITORY, revision=REVISION)


@pytest.mark.parametrize(
    ("option", "value"),
    [("--repository", "example/other"), ("--revision", "b" * 40), ("--revision", "a" * 39)],
)
def test_the_operator_names_what_is_signed(
    operator: Operator, capsys: pytest.CaptureFixture[str], option: str, value: str
) -> None:
    """The statement of another repository or commit gets no signature."""
    assert main(operator.argv(option, value)) == 2
    assert "describes another repository or commit" in capsys.readouterr().err
    assert not operator.out.exists()


def _without(field: str) -> Callable[[dict[str, Any]], object]:
    """Return a change that removes one field."""
    return lambda document: {k: v for k, v in document.items() if k != field}


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda _: [], "has missing or unknown fields"),
        (_without("subject"), "has missing or unknown fields"),
        (lambda document: document | {"note": ""}, "has missing or unknown fields"),
        (lambda document: document | {"_type": "x"}, "is not a conformance statement"),
        (lambda document: document | {"predicateType": "x"}, "is not a conformance statement"),
        (lambda document: document | {"subject": []}, "does not bind the staged files"),
        (
            lambda document: document | {"subject": document["subject"][::-1]},
            "does not bind the staged files",
        ),
        (lambda document: document | {"predicate": []}, "has no predicate object"),
        (
            lambda document: (
                document | {"predicate": _without("rehearsal")(document["predicate"])}
            ),
            "a rehearsal cannot be signed",
        ),
        (
            lambda document: document | {"predicate": document["predicate"] | {"rehearsal": 0}},
            "a rehearsal cannot be signed",
        ),
    ],
)
def test_another_statement_is_refused(
    operator: Operator, change: Callable[[dict[str, Any]], object], message: str
) -> None:
    """A document that the generator does not write gets no signature."""
    files = release()
    files[STATEMENT] = encode(change(json.loads(files[STATEMENT])))
    with pytest.raises(ValueError, match=message):
        sign_conformance(files, operator.key, repository=REPOSITORY, revision=REVISION)


def test_a_key_file_that_others_can_read_is_refused(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command uses the key loader that asks for the owner's permissions alone."""
    operator.ml_dsa.chmod(0o640)
    assert main(operator.argv()) == 2
    assert "gate ML-DSA-65 key" in capsys.readouterr().err
    assert not operator.out.exists()
