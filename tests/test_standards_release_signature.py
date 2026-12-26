# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — authenticating a real release provenance bundle in process
"""Authenticate the real ``build`` 1.4.4 SLSA bundle, then read its claims and subjects."""

from __future__ import annotations

import base64
import json
from dataclasses import FrozenInstanceError
from functools import cache
from gzip import decompress
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat import asn1
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sigstore.errors import VerificationError
from sigstore.models import Bundle

from rigor_foundry.standards_release_records import Distribution
from rigor_foundry.standards_release_signature import (
    IN_TOTO_MEDIA_TYPE,
    CallerPolicy,
    ProvenanceRefused,
    ReleaseSource,
    certificate_claims,
    certificate_policy,
    statement_subjects,
    verify_provenance,
)

FIXTURES = Path(__file__).parent / "fixtures" / "provenance"
BUILD_COMMIT = "70666a296c2e5bb7451f5a04eef259f6f943d0de"
BUILD_SOURCE = ReleaseSource("pypa/build", BUILD_COMMIT, "1.4.4")
WORKFLOW = "https://github.com/pypa/build/.github/workflows/cd.yml@refs/tags/1.4.4"


@cache
def bundle() -> bytes:
    """Return the real ``build`` 1.4.4 SLSA provenance bundle."""
    return decompress((FIXTURES / "build-1.4.4-slsa.json.gz").read_bytes())


@cache
def root() -> bytes:
    """Return the Sigstore Public Good trusted root the bundle was signed under."""
    return decompress((FIXTURES / "sigstore-public-root.json.gz").read_bytes())


def _statement() -> dict[str, Any]:
    """Return the bundle's signed statement as a document."""
    payload = json.loads(bundle())["dsseEnvelope"]["payload"]
    statement: dict[str, Any] = json.loads(base64.b64decode(payload))
    return statement


def test_a_real_bundle_is_authenticated_for_its_own_source() -> None:
    """Verify the bundle for its repository, commit and tag, then read every claim."""
    signed = verify_provenance(bundle(), root(), BUILD_SOURCE)
    assert signed.claims == {
        "issuer": "https://token.actions.githubusercontent.com",
        "signer_uri": WORKFLOW,
        "signer_digest": BUILD_COMMIT,
        "runner_environment": "github-hosted",
        "source_uri": "https://github.com/pypa/build",
        "source_digest": BUILD_COMMIT,
        "source_ref": "refs/tags/1.4.4",
        "config_uri": WORKFLOW,
        "config_digest": BUILD_COMMIT,
    }
    assert [subject.name for subject in signed.subjects] == [
        "build-1.4.4-py3-none-any.whl",
        "build-1.4.4.tar.gz",
    ]
    assert signed.subjects[0].sha256.startswith("8c3f48a6090b")
    assert signed.caller == ".github/workflows/cd.yml"


def test_the_caller_policy_binds_the_release_workflow_at_its_tag() -> None:
    """Accept the real certificate's caller for its own tag and refuse it for another."""
    certificate = Bundle.from_json(bundle()).signing_certificate
    policy = CallerPolicy(BUILD_SOURCE)
    policy.verify(certificate)
    assert policy.caller(certificate) == ".github/workflows/cd.yml"
    other = CallerPolicy(ReleaseSource("pypa/build", BUILD_COMMIT, "1.4.3"))
    assert other.caller(certificate) is None
    with pytest.raises(VerificationError, match="not a workflow of this release"):
        other.verify(certificate)


def _certificate(claim: int, said: str) -> x509.Certificate:
    """Return a new certificate with the real one's build claims, one of them replaced.

    ``claim`` is the last number of the claim's object identifier at Fulcio.
    """
    real = Bundle.from_json(bundle()).signing_certificate
    key = Ed25519PrivateKey.generate()
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(real.not_valid_before_utc)
        .not_valid_after(real.not_valid_after_utc)
    )
    for extension in real.extensions:
        if isinstance(extension.value, x509.UnrecognizedExtension):
            value = extension.value
            if value.oid.dotted_string == f"1.3.6.1.4.1.57264.1.{claim}":
                value = x509.UnrecognizedExtension(value.oid, asn1.encode_der(said))
            builder = builder.add_extension(value, critical=False)
    return builder.sign(key, None)


def test_only_a_runner_that_github_hosts_is_accepted() -> None:
    """A runner of the project's own could have been changed by an earlier job."""
    policy = certificate_policy(BUILD_SOURCE)
    policy.verify(Bundle.from_json(bundle()).signing_certificate)
    policy.verify(_certificate(11, "github-hosted"))
    owned = _certificate(11, "self-hosted")
    assert certificate_claims(owned)["runner_environment"] == "self-hosted"
    with pytest.raises(VerificationError, match="github-hosted"):
        policy.verify(owned)


@pytest.mark.parametrize(
    ("claim", "said"),
    [
        pytest.param(8, "https://token.actions.example.com", id="issuer"),
        pytest.param(12, "https://github.com/pypa/another", id="repository"),
        pytest.param(13, "0" * 40, id="commit"),
        pytest.param(14, "refs/tags/1.4.3", id="tag"),
        pytest.param(18, WORKFLOW.replace("1.4.4", "1.4.3"), id="caller at another tag"),
        pytest.param(18, WORKFLOW.replace("pypa/build", "pypa/another"), id="caller elsewhere"),
        pytest.param(19, "0" * 40, id="commit of the caller"),
    ],
)
def test_one_wrong_claim_is_enough_to_refuse_a_certificate(claim: int, said: str) -> None:
    """Every claim is judged by itself, also where the others still name the release."""
    with pytest.raises(VerificationError):
        certificate_policy(BUILD_SOURCE).verify(_certificate(claim, said))


@pytest.mark.parametrize(
    "source",
    [
        ReleaseSource("pypa/build", BUILD_COMMIT, "1.4.3"),
        ReleaseSource("pypa/build", "0" * 40, "1.4.4"),
        ReleaseSource("anulum/build", BUILD_COMMIT, "1.4.4"),
    ],
)
def test_a_bundle_for_another_release_commit_or_repository_is_refused(
    source: ReleaseSource,
) -> None:
    """Refuse the real bundle for any source but its own."""
    with pytest.raises(ProvenanceRefused) as refused:
        verify_provenance(bundle(), root(), source)
    assert refused.value.code == "release-bundle-unverified"


def test_a_changed_bundle_fails_however_its_transcript_reads() -> None:
    """Refuse the bundle once one byte of its signed payload changes."""
    document = json.loads(bundle())
    statement = _statement()
    statement["subject"][0]["digest"]["sha256"] = "0" * 64
    document["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    with pytest.raises(ProvenanceRefused) as refused:
        verify_provenance(json.dumps(document).encode(), root(), BUILD_SOURCE)
    assert refused.value.code == "release-bundle-unverified"


def test_a_root_that_is_not_a_trusted_root_is_refused() -> None:
    """Refuse verification under bytes that are not a Sigstore trusted root."""
    with pytest.raises(ProvenanceRefused) as refused:
        verify_provenance(bundle(), b"{}", BUILD_SOURCE)
    assert refused.value.code == "release-bundle-unverified"


def test_a_certificate_without_build_claims_is_incomplete() -> None:
    """Refuse a real certificate that carries no Fulcio build claims."""
    trusted = json.loads(root())
    authority = trusted["certificateAuthorities"][0]["certChain"]["certificates"][0]
    certificate = x509.load_der_x509_certificate(base64.b64decode(authority["rawBytes"]))
    with pytest.raises(ProvenanceRefused) as refused:
        certificate_claims(certificate)
    assert refused.value.code == "release-certificate-incomplete"


def test_the_signed_statement_names_its_subjects() -> None:
    """Read the real statement's subjects, sorted, each once with its SHA-256."""
    payload = json.dumps(_statement()).encode()
    subjects = statement_subjects(IN_TOTO_MEDIA_TYPE, payload)
    assert subjects[1] == Distribution("build-1.4.4.tar.gz", subjects[1].sha256)
    assert len(subjects[1].sha256) == 64


@pytest.mark.parametrize(
    ("media_type", "change"),
    [
        ("application/json", {}),
        (IN_TOTO_MEDIA_TYPE, {"_type": "https://in-toto.io/Statement/v0.1"}),
        (IN_TOTO_MEDIA_TYPE, {"predicateType": "https://slsa.dev/provenance/v0.2"}),
        (IN_TOTO_MEDIA_TYPE, {"subject": []}),
        (IN_TOTO_MEDIA_TYPE, {"subject": "build"}),
        (IN_TOTO_MEDIA_TYPE, {"subject": ["build"]}),
        (IN_TOTO_MEDIA_TYPE, {"subject": [{"name": "build", "digest": {}}]}),
        (IN_TOTO_MEDIA_TYPE, {"subject": [{"name": "", "digest": {"sha256": "a" * 64}}]}),
        (
            IN_TOTO_MEDIA_TYPE,
            {"subject": [{"name": "b", "digest": {"sha256": "a" * 64}}] * 2},
        ),
        (IN_TOTO_MEDIA_TYPE, {"subject": [{"name": "b", "digest": "a"}]}),
    ],
)
def test_a_statement_that_is_not_slsa_provenance_is_refused(
    media_type: str, change: dict[str, Any]
) -> None:
    """Refuse another media type, statement type, predicate, or a malformed subject list."""
    payload = json.dumps(_statement() | change).encode()
    with pytest.raises(ProvenanceRefused) as refused:
        statement_subjects(media_type, payload)
    assert refused.value.code == "release-statement-invalid"


def test_a_payload_that_is_not_json_is_refused() -> None:
    """Refuse a payload that does not parse."""
    with pytest.raises(ProvenanceRefused) as refused:
        statement_subjects(IN_TOTO_MEDIA_TYPE, b"not json")
    assert refused.value.code == "release-statement-invalid"


def test_the_source_names_its_repository_address_and_tag_reference() -> None:
    """Derive the repository URI and the tag reference from the source."""
    assert BUILD_SOURCE.uri == "https://github.com/pypa/build"
    assert BUILD_SOURCE.ref == "refs/tags/1.4.4"


def test_a_source_and_what_was_authenticated_cannot_be_changed() -> None:
    """Nothing can be exchanged between the check and its use."""
    signed = verify_provenance(bundle(), root(), BUILD_SOURCE)
    for record, field in ((BUILD_SOURCE, "commit"), (signed, "claims")):
        with pytest.raises(FrozenInstanceError):
            setattr(record, field, None)
