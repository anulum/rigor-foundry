# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — plan admission CLI tests
"""Run ``rigor plan-admission`` on real key files and real documents."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from rigor_foundry.cli import main
from rigor_foundry.plan_admission import GateKey
from rigor_foundry.version import __version__

_PREFIX = b"RIGOR-FOUNDRY-ED25519\x00v1\x00\x00\x1frigor-foundry.plan-admission.v1"
_CHANGESET: dict[str, object] = {
    "approvals": [],
    "base_definitions": {"AGENTIC-1": "b" * 64},
    "changeset_id": "cs-019a2f00-1111-7222-8333-444455556666",
    "effective_profile_lock_sha256": "a" * 64,
    "namespaces": ["FOUNDRY", "AGENTIC"],
    "patches": [{"op": "replace", "path": "/items/AGENTIC-1", "value": {"id": "AGENTIC-1"}}],
    "pending_requests": [],
    "schema_version": "plan_changeset.v1",
    "template_id": "feature_programme",
    "template_version": "1.0.0",
}
_FINDINGS = [{"blocking": False, "code": "licence-file", "message": "found", "subject": None}]
_PRIOR = {"AGENTIC-1": "b" * 64, "AGENTIC-2": "c" * 64}


def _pem(key: Ed25519PrivateKey | MLDSA65PrivateKey, path: Path, mode: int = 0o600) -> Path:
    """Write one unencrypted PKCS #8 PEM key file with the given mode."""
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(mode)
    return path


def _json(path: Path, value: object) -> Path:
    """Write one JSON document."""
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


class Operator:
    """One operator's real key files and documents in a temporary directory."""

    def __init__(self, root: Path) -> None:
        self.key = GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 2)
        self.ed25519 = _pem(self.key.ed25519, root / "gate-ed25519.pem")
        self.ml_dsa = _pem(self.key.ml_dsa_65, root / "gate-ml-dsa-65.pem")
        self.changeset = _json(root / "changeset.json", _CHANGESET)
        self.findings = _json(root / "findings.json", _FINDINGS)
        self.prior = _json(root / "prior-definitions.json", _PRIOR)
        self.out = root / "envelope.dsse.json"

    def argv(self, *extra: str) -> list[str]:
        """Return a complete command line, then ``extra``."""
        return [
            "plan-admission",
            "--changeset",
            str(self.changeset),
            "--findings",
            str(self.findings),
            "--prior-definitions",
            str(self.prior),
            "--profile-lock-sha256",
            "a" * 64,
            "--pack",
            f"pack={'d' * 64}",
            "--pack",
            f"other={'e' * 64}",
            "--ed25519-key",
            str(self.ed25519),
            "--ml-dsa-65-key",
            str(self.ml_dsa),
            "--key-epoch",
            "2",
            "--valid-minutes",
            "30",
            "--out",
            str(self.out),
            *extra,
        ]


@pytest.fixture
def operator(tmp_path: Path) -> Operator:
    """Return fresh, untrusted operator material."""
    return Operator(tmp_path)


def test_the_cli_signs_a_verifiable_attestation_once(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The envelope verifies against the key files; a second run never overwrites it."""
    assert main(operator.argv("--issued-at", "2026-12-07T01:00:00Z")) == 0
    summary = json.loads(capsys.readouterr().out)
    envelope_bytes = operator.out.read_bytes()
    assert not envelope_bytes.endswith(b"\n")
    assert summary == {
        "attester_key_id": operator.key.stem(),
        "changeset_id": _CHANGESET["changeset_id"],
        "envelope": str(operator.out),
        "expires_at_utc": "2026-12-07T01:30:00Z",
        "issued_at_utc": "2026-12-07T01:00:00Z",
        "key_bundle": operator.key.bundle(),
        "plan_admission_attestation_sha256": hashlib.sha256(envelope_bytes).hexdigest(),
    }

    envelope = json.loads(envelope_bytes)
    payload = base64.b64decode(envelope["payload"], validate=True)
    pae = b"DSSEv1 28 application/vnd.in-toto+json %d %s" % (len(payload), payload)
    message = _PREFIX + hashlib.sha256(pae).digest()
    classical, post_quantum = (
        base64.b64decode(row["sig"], validate=True) for row in envelope["signatures"]
    )
    operator.key.ed25519.public_key().verify(classical, message)
    operator.key.ml_dsa_65.public_key().verify(
        post_quantum, message, context=b"gotm.hybrid-dsse.v1"
    )
    predicate = json.loads(payload)["predicate"]
    assert predicate["rigor_foundry_version"] == __version__
    assert predicate["standard_pack_sha256s"] == {"other": "e" * 64, "pack": "d" * 64}
    findings = b'[{"blocking":false,"code":"licence-file","message":"found","subject":null}]'
    assert predicate["findings_jcs_sha256"] == hashlib.sha256(findings).hexdigest()

    assert main(operator.argv("--issued-at", "2026-12-07T01:00:00Z")) == 2
    assert "output path already exists" in capsys.readouterr().err
    assert operator.out.read_bytes() == envelope_bytes


def test_the_issue_time_defaults_to_now(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """Without ``--issued-at`` the window opens at the current second."""
    before = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    assert main(operator.argv()) == 0
    after = datetime.now(UTC).replace(tzinfo=None, microsecond=0)
    summary = json.loads(capsys.readouterr().out)
    issued = datetime.strptime(summary["issued_at_utc"], "%Y-%m-%dT%H:%M:%SZ")
    expires = datetime.strptime(summary["expires_at_utc"], "%Y-%m-%dT%H:%M:%SZ")
    assert before <= issued <= after
    assert expires - issued == timedelta(minutes=30)


def test_documents_of_the_wrong_kind_are_refused(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two documents must be objects and the findings an array; names must not repeat."""
    _json(operator.changeset, [_CHANGESET])
    assert main(operator.argv()) == 2
    assert "plan change set must be a JSON object" in capsys.readouterr().err
    _json(operator.changeset, _CHANGESET)
    _json(operator.findings, {"findings": _FINDINGS})
    assert main(operator.argv()) == 2
    assert "evaluation findings must be a JSON array" in capsys.readouterr().err
    operator.findings.write_text('[{"rule": "licence-file", "rule": "readme"}]', encoding="utf-8")
    assert main(operator.argv()) == 2
    assert "evaluation findings repeats the member name 'rule'" in capsys.readouterr().err
    _json(operator.findings, _FINDINGS)
    _json(operator.prior, [_PRIOR])
    assert main(operator.argv()) == 2
    assert "prior definitions must be a JSON object" in capsys.readouterr().err
    assert not operator.out.exists()


def test_a_blocking_finding_and_a_changed_graph_are_refused(
    operator: Operator, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command signs nothing that its own evaluation speaks against."""
    _json(operator.findings, [{**_FINDINGS[0], "blocking": True}])
    assert main(operator.argv()) == 2
    assert "findings[0] is blocking: licence-file" in capsys.readouterr().err
    _json(operator.findings, _FINDINGS)
    _json(operator.prior, {"AGENTIC-2": "c" * 64})
    assert main(operator.argv()) == 2
    assert "the graph has another definition of: AGENTIC-1" in capsys.readouterr().err
    assert not operator.out.exists()


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (("--pack", f"pack={'f' * 64}"), "standard pack 'pack' is named twice"),
        (("--key-epoch", "0"), "gate key epoch must be an integer from 1 to 2**53 - 1"),
        (
            ("--key-epoch", "9007199254740992"),
            "gate key epoch must be an integer from 1 to 2**53 - 1",
        ),
        (
            ("--issued-at", "9999-12-31T23:59:59Z"),
            "the validity window ends after the last representable time",
        ),
        (("--profile-lock-sha256", "f" * 64), "another effective profile lock"),
    ],
)
def test_inconsistent_requests_are_refused(
    operator: Operator,
    capsys: pytest.CaptureFixture[str],
    extra: tuple[str, ...],
    message: str,
) -> None:
    """A repeated pack, an epoch out of range, an unrepresentable window or a profile drift."""
    assert main(operator.argv(*extra)) == 2
    assert message in capsys.readouterr().err
    assert not operator.out.exists()


def test_key_files_are_checked_before_signing(
    operator: Operator, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exposed, swapped, undecodable and encrypted key files are all refused."""
    operator.ed25519.chmod(0o640)
    assert main(operator.argv()) == 2
    assert "gate Ed25519 key must not grant group or other permissions" in capsys.readouterr().err
    operator.ed25519.chmod(0o600)

    swapped = operator.argv("--ml-dsa-65-key", str(operator.ed25519))
    assert main(swapped) == 2
    assert "gate ML-DSA-65 key must be ML-DSA-65" in capsys.readouterr().err
    swapped = operator.argv("--ed25519-key", str(operator.ml_dsa))
    assert main(swapped) == 2
    assert "gate Ed25519 key must be Ed25519" in capsys.readouterr().err

    garbage = tmp_path / "garbage.pem"
    garbage.write_text("not a key\n", encoding="utf-8")
    garbage.chmod(0o600)
    assert main(operator.argv("--ml-dsa-65-key", str(garbage))) == 2
    assert "gate ML-DSA-65 key must be unencrypted ML-DSA-65 PEM" in capsys.readouterr().err

    encrypted = tmp_path / "encrypted.pem"
    encrypted.write_bytes(
        operator.key.ml_dsa_65.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"passphrase"),
        )
    )
    encrypted.chmod(0o600)
    assert main(operator.argv("--ml-dsa-65-key", str(encrypted))) == 2
    assert "gate ML-DSA-65 key must be unencrypted ML-DSA-65 PEM" in capsys.readouterr().err
    assert not operator.out.exists()


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        (("--pack", "pack"), "a standard pack must be given as PACK_ID=SHA256"),
        (("--valid-minutes", "0"), "whole number of minutes from 1 to 1440"),
        (("--valid-minutes", "1441"), "whole number of minutes from 1 to 1440"),
        (("--valid-minutes", "-5"), "whole number of minutes from 1 to 1440"),
        (("--valid-minutes", "ten"), "whole number of minutes from 1 to 1440"),
        (("--issued-at", "2026-12-07 01:00:00Z"), "--issued-at must be YYYY-MM-DDTHH:MM:SSZ"),
        (("--issued-at", "2026-02-30T00:00:00Z"), "--issued-at must be a valid calendar time"),
    ],
)
def test_malformed_arguments_stop_the_parser(
    operator: Operator,
    capsys: pytest.CaptureFixture[str],
    extra: tuple[str, ...],
    message: str,
) -> None:
    """Argument errors exit with status 2 before any file is read."""
    with pytest.raises(SystemExit) as stopped:
        main(operator.argv(*extra))
    assert stopped.value.code == 2
    assert message in capsys.readouterr().err
