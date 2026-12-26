# SPDX-License-Identifier: AGPL-3.0-or-later
# Commercial license available
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Tier 0 v2 release fixtures: workflows, bundles and sealed packets
"""Workflows, attestation bundles and sealed packets for the release-row tests.

Ported from the test suite of the ecosystem's reviewed Tier 0 v2 checker. The
workflows are committed into real repositories; the packets are written to real
directories with a real ``SHA256SUMS``, and found by
:func:`rigor_foundry.tier0_slsa_packets.find_slsa_verification_packets`. The file
stays AGPL-3.0-or-later with the code it supports.
"""

from __future__ import annotations

import base64
import hashlib
import json
from functools import cache
from pathlib import Path

from release_workflow_support import BUILD_RELEASE
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.tier0_repository import (
    RemoteFacts,
    RepoKind,
    Tier0Snapshot,
    read_committed_tree,
)
from rigor_foundry.tier0_slsa_packets import find_slsa_verification_packets
from rigor_foundry.tier0_view import Tier0View, build_view

SHA_REUSABLE = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
SHA_CHECKOUT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
SHA_SETUP_PY = "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
SHA_ATTEST = "4d101475d8b20a2381f78447822ac1eab6504dd8"
SHA_WHEELS = "9f8e7d6c5b4a392817162534435261708998a7b6"
SHA_GENERATOR = "b8c7d6e5f4a39281706f5e4d3c2b1a0987654321"
WHEEL_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
OTHER_DIGEST = "1" * 64
RELEASE_TAG = "v0.1.0"
RELEASE_COMMIT = "c" * 40

VALID_CALLER_WF = f"""name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  build-and-attest:
    permissions:
      contents: read
      id-token: write
      attestations: write
    uses: anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}
"""

OWN_BUILD = {
    ".github/workflows/release.yml": VALID_CALLER_WF.replace(
        f"anulum/demo/.github/workflows/reusable-build.yml@{SHA_REUSABLE}",
        "./.github/workflows/build-release.yml",
    ),
    ".github/workflows/build-release.yml": BUILD_RELEASE,
}
"""A release workflow and the build workflow of the same repository that it calls."""

VALID_REUSABLE_WF = f"""name: Reusable Build and Attest
on:
  workflow_call:
permissions:
  contents: read
jobs:
  build-and-attest:
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      attestations: write
      contents: read
    steps:
      - uses: actions/checkout@{SHA_CHECKOUT}  # v7.0.1
      - uses: actions/setup-python@{SHA_SETUP_PY}  # v7.1.0
        with:
          python-version: "3.12"
      - name: Build distributions
        run: |
          python -m pip install build
          python -m build --no-isolation
      - name: Attest build provenance
        uses: actions/attest-build-provenance@{SHA_ATTEST}  # v4.2.2
        with:
          subject-path: "dist/*"
"""

VALID_MULTIJOB_REUSABLE_WF = f"""name: Reusable Matrix Build and Attest
on:
  workflow_call:
permissions: {{}}
jobs:
  build-wheels:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@{SHA_CHECKOUT}
      - uses: pypa/cibuildwheel@{SHA_WHEELS}
  attest:
    needs: [build-wheels]
    runs-on: ubuntu-24.04
    permissions:
      id-token: write
      attestations: write
      contents: read
    steps:
      - uses: actions/attest-build-provenance@{SHA_ATTEST}
        with:
          subject-checksums: "dist/SHA256SUMS"
"""

VALID_GENERATOR_WF = f"""name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read
jobs:
  provenance:
    permissions:
      id-token: write
      contents: read
      actions: read
    uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@{SHA_GENERATOR}
"""


def make_gh_bundle(
    digest: str = WHEEL_DIGEST,
    repo_slug: str = "demo",
    workflow: str = ".github/workflows/reusable-build.yml",
) -> str:
    """Return a Sigstore bundle whose statement names the subject and the signer workflow."""
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": f"{repo_slug.replace('-', '_')}-0.1.0-py3-none-any.whl",
                "digest": {"sha256": digest},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "repository": f"https://github.com/anulum/{repo_slug}",
                        "path": ".github/workflows/release.yml",
                    }
                }
            },
            "runDetails": {
                "builder": {
                    "id": f"https://github.com/anulum/{repo_slug}/{workflow}@refs/tags/v0.1.0"
                }
            },
        },
    }
    payload = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    bundle = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": payload,
            "signatures": [],
        },
    }
    return json.dumps(bundle) + "\n"


def make_slsa_provenance(digest: str = WHEEL_DIGEST, repo_slug: str = "demo") -> str:
    """Return an SLSA generator provenance envelope for the subject."""
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": f"{repo_slug.replace('-', '_')}-0.1.0-py3-none-any.whl",
                "digest": {"sha256": digest},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": {
            "builder": {
                "id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/"
                "generator_generic_slsa3.yml@refs/tags/v2.1.0"
            }
        },
    }
    payload = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    envelope = {
        "payloadType": "application/vnd.in-toto+json",
        "payload": payload,
        "signatures": [],
    }
    return json.dumps(envelope) + "\n"


SAMPLE_GH_BUNDLE = make_gh_bundle()
SAMPLE_SLSA_PROVENANCE = make_slsa_provenance()
STUB_EMPTY_BUNDLE = (
    '{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",'
    '"verificationMaterial":{},"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"e30="}}\n'
)


def seal_packet(
    packet_dir: Path, files: dict[str, str], *, tamper_file: str | None = None
) -> Path:
    """Write ``files`` and a ``SHA256SUMS`` over them; optionally change one file afterwards."""
    packet_dir.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for relative, text in sorted(files.items()):
        target = packet_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        lines.append(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {relative}")
    (packet_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if tamper_file is not None:
        (packet_dir / tamper_file).write_text("tampered content\n", encoding="utf-8")
    return packet_dir


def valid_gh_transcript(
    slug: str = "demo",
    reusable: str = "reusable-build.yml",
    bundle_name: str = "attestation-bundle.jsonl",
    *,
    multiline: bool = False,
    commit: str = RELEASE_COMMIT,
) -> str:
    """Return a transcript of a successful ``gh attestation verify`` for a release."""
    separator = " \\\n  " if multiline else " "
    wheel = f"dist/{slug.replace('-', '_')}-0.1.0-py3-none-any.whl"
    return (
        "$ gh --version\n"
        "gh version 2.63.2 (2026-12-01)\n"
        f"$ gh attestation verify {wheel}{separator}"
        f"--bundle {bundle_name}{separator}"
        f"--repo anulum/{slug}{separator}"
        f"--signer-workflow anulum/{slug}/.github/workflows/{reusable}{separator}"
        f"--signer-digest {commit} --source-digest {commit}{separator}"
        f"--source-ref refs/tags/{RELEASE_TAG} --deny-self-hosted-runners\n"
        f"Loaded digest sha256:{WHEEL_DIGEST} for file://{wheel}\n"
        "Verification succeeded!\n"
    )


def valid_slsa_transcript(slug: str = "demo", provenance: str = "multiple.intoto.jsonl") -> str:
    """Return a transcript of a successful ``slsa-verifier verify-artifact`` for the repository."""
    return (
        "slsa-verifier version v2.6.0\n"
        f"{WHEEL_DIGEST}  {slug}-0.1.0-py3-none-any.whl\n"
        f"$ slsa-verifier verify-artifact dist/{slug}-0.1.0-py3-none-any.whl "
        f"--provenance-path {provenance} "
        f"--source-uri github.com/anulum/{slug} --source-tag {RELEASE_TAG}\n"
        "PASSED: Verified SLSA provenance\n"
    )


@cache
def git_runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def committed_repository(root: Path, files: dict[str, str]) -> GitRepository:
    """Commit ``files`` into a new repository at ``root``."""
    repository = GitRepository.create(root)
    for relative, text in files.items():
        repository.write_text(relative, text)
    repository.commit()
    return repository


def release_view(
    root: Path,
    files: dict[str, str] | None = None,
    *,
    evidence: Path | None = None,
    pypi: bool | None = True,
    name: str | None = None,
    remote: RemoteFacts | None = None,
    tags: tuple[str, ...] = (),
) -> Tier0View:
    """Return the view of a committed repository under a captured snapshot.

    The repository is published when ``pypi``, unless it is ``None`` because nobody
    looked. It carries the release ``tags``, has the
    mirror settings ``remote``, and the snapshot holds the packets under ``evidence``.
    """
    if files is not None:
        committed_repository(root, files)
    committed = read_committed_tree(
        git_runner(), root.name if name is None else name, root, RepoKind.FLAGSHIP
    )
    snapshot = Tier0Snapshot(
        remote=remote or RemoteFacts(),
        pypi_published=pypi,
        release_tags=tags,
        slsa_verification_packets=find_slsa_verification_packets(evidence)
        if evidence is not None
        else (),
    )
    return build_view(committed, snapshot)
