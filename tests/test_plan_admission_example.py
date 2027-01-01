# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — admission of the published ORDINANTIA example
"""Read the plan example from ORDINANTIA and refuse a change of operation alone."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from rigor_foundry.cli import main
from rigor_foundry.plan_admission import AdmissionClaim, GateKey, emit_plan_admission
from rigor_foundry.version import __version__

_EXAMPLE = Path(__file__).parent / "fixtures/plan-changeset-1/plan_changeset.v1.json"
_FILE_SHA256 = "b9e4bc8e26cb78ac109733fe2e252a2da8f39cf87e605f492643cd97f2cff34f"
# The statement covers the change set with only the attestation digest set to null.
# RFC 8785 writes the example’s estimate of 2.0 hours as 2.
_SUBJECT_SHA256 = "bbec7947ac5dca2130a0c08bfde0436c5c4072f53550350c91104c1ec88b46b9"
_PRIOR = {"AGENTIC-42": "b" * 64}
_REFUSAL = "changeset.patches[0] must replace one whole item"


def _key_file(path: Path, key: Ed25519PrivateKey | MLDSA65PrivateKey) -> str:
    """Write a fresh key for one invocation of the local operator command."""
    path.touch(mode=0o600, exist_ok=False)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path)


def test_the_published_plan_and_one_changed_operation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The function and command admit the same whole item and both refuse an addition."""
    raw = _EXAMPLE.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == _FILE_SHA256
    example = json.loads(raw)
    key = GateKey(Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate(), 2)
    claim = AdmissionClaim(
        profile_lock_sha256="a" * 64,
        standard_pack_sha256s={"pack": "d" * 64},
        findings_jcs_sha256=hashlib.sha256(b"[]").hexdigest(),
        rigor_foundry_version=__version__,
        issued_at_utc="2026-12-07T02:00:00Z",
        expires_at_utc="2026-12-07T02:30:00Z",
    )
    admission = emit_plan_admission(example, claim, key, findings=[], prior_definitions=_PRIOR)
    findings = tmp_path / "findings.json"
    findings.write_bytes(b"[]")
    prior = tmp_path / "prior.json"
    prior.write_text(json.dumps(_PRIOR), encoding="utf-8")
    args = [
        "plan-admission",
        "--findings",
        str(findings),
        "--prior-definitions",
        str(prior),
        "--profile-lock-sha256",
        claim.profile_lock_sha256,
        "--pack",
        f"pack={'d' * 64}",
        "--ed25519-key",
        _key_file(tmp_path / "ed.pem", key.ed25519),
        "--ml-dsa-65-key",
        _key_file(tmp_path / "ml.pem", key.ml_dsa_65),
        "--key-epoch",
        str(key.epoch),
        "--issued-at",
        claim.issued_at_utc,
        "--valid-minutes",
        "30",
    ]
    out = tmp_path / "admitted.json"
    assert main([*args, "--changeset", str(_EXAMPLE), "--out", str(out)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["key_bundle"] == admission.key_bundle
    envelope = out.read_bytes()
    assert summary["plan_admission_attestation_sha256"] == hashlib.sha256(envelope).hexdigest()
    payload = json.loads(envelope)["payload"]
    assert payload == json.loads(admission.envelope)["payload"]
    statement = json.loads(base64.b64decode(payload, validate=True))
    assert statement["subject"] == [
        {"name": example["changeset_id"], "digest": {"sha256": _SUBJECT_SHA256}}
    ]
    assert statement["predicate"]["base_definitions"] == _PRIOR
    assert statement["predicate"]["verdict"] == "ADMIT"

    assert raw.count(b'"op": "replace"') == 1
    changed_bytes = raw.replace(b'"op": "replace"', b'"op": "add"')
    added = json.loads(changed_bytes)
    with pytest.raises(ValueError) as refusal:
        emit_plan_admission(added, claim, key, findings=[], prior_definitions=_PRIOR)
    assert str(refusal.value) == _REFUSAL
    changed = tmp_path / "added.json"
    changed.write_bytes(changed_bytes)
    refused = tmp_path / "refused.json"
    assert main([*args, "--changeset", str(changed), "--out", str(refused)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert _REFUSAL in captured.err
    assert not refused.exists()
    assert out.read_bytes() == envelope
    assert _EXAMPLE.read_bytes() == raw
