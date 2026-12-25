# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — authenticate one release provenance bundle in process
"""Authenticate one Sigstore provenance bundle of a release, then read what it says.

The bundle is verified in process, under a pinned Sigstore trusted root, by the
``sigstore`` library: no ``gh`` process runs and no recorded output is read, so
a changed bundle whose transcript still says "success" fails here. The signing
certificate must have been issued to a GitHub Actions run of the release's own
repository, at its source commit and its tag, by a caller workflow of that
repository at that tag and commit (its Build Config URI and digest), and the run must have used a
runner that GitHub hosts. Only after that are the
certificate's build claims read, so a claim is never classified before it is
authenticated.

This module needs RIGOR's ``provenance`` extra; the release gate imports it
only when ``sigstore`` is installed, and reports the gate unassessed otherwise.

The signed statement must be an in-toto v1 statement of SLSA provenance v1,
naming each subject once with its SHA-256.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Final, cast

from cryptography import x509
from cryptography.hazmat import asn1
from sigstore.errors import Error as SigstoreError
from sigstore.errors import VerificationError
from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import Verifier
from sigstore.verify.policy import (
    AllOf,
    OIDCBuildConfigDigest,
    OIDCIssuerV2,
    OIDCRunnerEnvironment,
    OIDCSourceRepositoryDigest,
    OIDCSourceRepositoryRef,
    OIDCSourceRepositoryURI,
)

from .standards_release_records import Distribution

GITHUB_ISSUER: Final = "https://token.actions.githubusercontent.com"
HOSTED_RUNNER: Final = "github-hosted"
SLSA_PROVENANCE: Final = "https://slsa.dev/provenance/v1"
IN_TOTO_STATEMENT: Final = "https://in-toto.io/Statement/v1"
IN_TOTO_MEDIA_TYPE: Final = "application/vnd.in-toto+json"
_CLAIM_OIDS: Final = {
    "issuer": "1.3.6.1.4.1.57264.1.8",
    "signer_uri": "1.3.6.1.4.1.57264.1.9",
    "signer_digest": "1.3.6.1.4.1.57264.1.10",
    "runner_environment": "1.3.6.1.4.1.57264.1.11",
    "source_uri": "1.3.6.1.4.1.57264.1.12",
    "source_digest": "1.3.6.1.4.1.57264.1.13",
    "source_ref": "1.3.6.1.4.1.57264.1.14",
    "config_uri": "1.3.6.1.4.1.57264.1.18",
    "config_digest": "1.3.6.1.4.1.57264.1.19",
}
"""The Fulcio certificate extensions read, each a DER UTF8String."""


class ProvenanceRefused(ValueError):
    """Raised with a reason code when a bundle cannot be authenticated or read."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


@dataclass(frozen=True)
class ReleaseSource:
    """The GitHub repository, source commit and tag a release was built from."""

    github: str
    commit: str
    release: str

    @property
    def uri(self) -> str:
        """Return the repository's GitHub address."""
        return f"https://github.com/{self.github}"

    @property
    def ref(self) -> str:
        """Return the release tag's full reference."""
        return f"refs/tags/{self.release}"


@dataclass(frozen=True)
class SignedProvenance:
    """An authenticated bundle's certificate claims, caller workflow and statement subjects."""

    claims: Mapping[str, str]
    caller: str
    subjects: tuple[Distribution, ...]


class CallerPolicy:
    """A Sigstore policy: the certificate's caller is a workflow of the release, at its tag.

    The Build Config URI must be exactly
    ``https://github.com/<repository>/.github/workflows/<file>@refs/tags/<tag>``.
    """

    def __init__(self, source: ReleaseSource) -> None:
        self.pattern = re.compile(
            re.escape(f"{source.uri}/")
            + r"(?P<path>\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml)"
            + re.escape(f"@{source.ref}")
        )

    def caller(self, certificate: x509.Certificate) -> str | None:
        """Return the caller workflow's path, or ``None`` when the URI is not this release's."""
        found = self.pattern.fullmatch(certificate_claims(certificate)["config_uri"])
        return None if found is None else found["path"]

    def verify(self, cert: x509.Certificate) -> None:
        """Refuse a certificate whose caller is not a workflow of this release at its tag."""
        if self.caller(cert) is None:
            raise VerificationError("the certificate's caller is not a workflow of this release")


def certificate_claims(certificate: x509.Certificate) -> dict[str, str]:
    """Return the build claims a Fulcio certificate carries.

    Parameters
    ----------
    certificate : x509.Certificate
        A signing certificate.

    Returns
    -------
    dict[str, str]
        The issuer, the build signer and config URIs and digests, the runner's
        environment, and the source repository's URI, digest and ref, by name.

    Raises
    ------
    ProvenanceRefused
        With ``release-certificate-incomplete`` when a claim is absent or is
        not a DER UTF8String.
    """
    claims: dict[str, str] = {}
    for name, oid in _CLAIM_OIDS.items():
        try:
            extension = certificate.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
            raw = cast(x509.UnrecognizedExtension, extension.value).value
            claims[name] = asn1.decode_der(str, raw)
        except (x509.ExtensionNotFound, ValueError) as error:
            raise ProvenanceRefused(
                "release-certificate-incomplete", f"the certificate's {name} cannot be read"
            ) from error
    return claims


def statement_subjects(media_type: str, statement: bytes) -> tuple[Distribution, ...]:
    """Return the subjects of a signed SLSA provenance statement.

    Parameters
    ----------
    media_type : str
        The DSSE payload type the bundle declared.
    statement : bytes
        The signed payload.

    Returns
    -------
    tuple[Distribution, ...]
        Each subject's name and SHA-256, sorted by name.

    Raises
    ------
    ProvenanceRefused
        With ``release-statement-invalid`` when the payload is not an in-toto
        v1 SLSA provenance v1 statement naming each subject once by SHA-256.
    """
    try:
        document = json.loads(statement)
    except ValueError as error:
        raise ProvenanceRefused("release-statement-invalid", "not JSON") from error
    if (
        media_type != IN_TOTO_MEDIA_TYPE
        or not isinstance(document, dict)
        or document.get("_type") != IN_TOTO_STATEMENT
        or document.get("predicateType") != SLSA_PROVENANCE
        or not isinstance(document.get("subject"), list)
        or not document["subject"]
    ):
        raise ProvenanceRefused(
            "release-statement-invalid", "not an in-toto v1 SLSA provenance v1 statement"
        )
    found: dict[str, Distribution] = {}
    for subject in document["subject"]:
        name = subject.get("name") if isinstance(subject, dict) else None
        digests = subject.get("digest") if isinstance(subject, dict) else None
        digest = digests.get("sha256") if isinstance(digests, dict) else None
        if not isinstance(name, str) or not name or not isinstance(digest, str) or name in found:
            raise ProvenanceRefused(
                "release-statement-invalid", "a subject is unnamed, repeated or has no SHA-256"
            )
        found[name] = Distribution(name, digest)
    return tuple(found[key] for key in sorted(found))


def certificate_policy(source: ReleaseSource) -> AllOf:
    """Return what the certificate of a release's bundle has to say.

    Parameters
    ----------
    source : ReleaseSource
        The repository, source commit and tag of the release.

    Returns
    -------
    AllOf
        The Sigstore policy: GitHub issued the identity for a run of a workflow of this
        repository, at this commit and tag, on a runner that GitHub hosts.
    """
    return AllOf(
        [
            OIDCIssuerV2(GITHUB_ISSUER),
            OIDCRunnerEnvironment(HOSTED_RUNNER),
            OIDCSourceRepositoryURI(source.uri),
            OIDCSourceRepositoryDigest(source.commit),
            OIDCSourceRepositoryRef(source.ref),
            OIDCBuildConfigDigest(source.commit),
            CallerPolicy(source),
        ]
    )


def verify_provenance(bundle: bytes, root: bytes, source: ReleaseSource) -> SignedProvenance:
    """Authenticate a bundle for the release's source, then read its claims and subjects.

    Parameters
    ----------
    bundle : bytes
        A Sigstore bundle exactly as supplied.
    root : bytes
        The pinned Sigstore trusted root.
    source : ReleaseSource
        The repository, source commit and tag the bundle must have been signed for.

    Returns
    -------
    SignedProvenance
        The authenticated certificate's claims and the statement's subjects.

    Raises
    ------
    ProvenanceRefused
        With ``release-bundle-unverified`` when the bundle does not verify under the
        root and the source, or the codes of :func:`statement_subjects` and
        :func:`certificate_claims`.
    """
    caller = CallerPolicy(source)
    policy = certificate_policy(source)
    try:
        parsed = Bundle.from_json(bundle)
        with TemporaryDirectory(prefix="rigor-release-root-") as directory:
            path = Path(directory) / "root.json"
            path.write_bytes(root)
            verifier = Verifier(trusted_root=TrustedRoot.from_file(str(path)))
        media_type, statement = verifier.verify_dsse(parsed, policy)
    except (ValueError, SigstoreError) as error:
        raise ProvenanceRefused("release-bundle-unverified", str(error)) from error
    subjects = statement_subjects(media_type, statement)
    certificate = parsed.signing_certificate
    workflow = caller.caller(certificate) or ""
    return SignedProvenance(certificate_claims(certificate), workflow, subjects)
