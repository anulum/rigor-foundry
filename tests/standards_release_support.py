# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — real release material for the R02 release gate's tests
"""Real ``build`` 1.4.4 release material: its objects, bundle, root, digests and records.

The repository is rebuilt from the real Git objects of ``pypa/build``'s
annotated tag ``1.4.4``: the tag object, its commit (kept shallow, without
parents), the tree and the blobs. The bundle line is the exact JSON line the
sealed ``gh`` record verified, and the record holds two real ``gh attestation
verify`` runs.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess  # nosec B404
from base64 import b64decode, b64encode
from functools import cache
from gzip import decompress
from pathlib import Path
from typing import Any

from pypi_attestations import Attestation

FIXTURES = Path(__file__).parent / "fixtures" / "provenance"
TAG_OBJECT = "cd196bffc48e94fe3551f79d309086a1bfc084b9"
TAGGED_AT = "2026-04-22T20:52:46Z"
"""The tag object's own tagger time, standing in the scope for the release's publication."""
SOURCE = "70666a296c2e5bb7451f5a04eef259f6f943d0de"
WHEEL = "build-1.4.4-py3-none-any.whl"
SDIST = "build-1.4.4.tar.gz"
DIGESTS = {
    WHEEL: "8c3f48a6090b39edec1a273d2d57949aaf13723b01e02f9d518396887519f64d",
    SDIST: "f832ae053061f3fb524af812dc94b8b84bac6880cd587630e3b5d91a6a9c1703",
}


def _git(root: Path, *arguments: str, data: bytes | None = None) -> str:
    """Run Git in ``root`` and return its output."""
    git = shutil.which("git")
    assert git is not None
    completed = subprocess.run(  # nosec B603
        [git, *arguments], cwd=root, input=data, capture_output=True, check=True
    )
    return completed.stdout.decode()


def build_repository(root: Path) -> Path:
    """Rebuild ``pypa/build`` at its tag ``1.4.4`` from the real objects and return it."""
    root.mkdir(parents=True)
    _git(root, "init", "-q", "--initial-branch=main")
    _git(root, "unpack-objects", "-q", data=(FIXTURES / "build-1.4.4-source.pack").read_bytes())
    (root / ".git" / "shallow").write_text(f"{SOURCE}\n", encoding="utf-8")
    _git(root, "update-ref", "refs/tags/1.4.4", TAG_OBJECT)
    _git(root, "update-ref", "refs/heads/main", SOURCE)
    _git(root, "checkout", "-q", "main")
    return root


@cache
def bundle_line() -> bytes:
    """Return the real bundle as the exact JSON line ``gh`` verified."""
    document = json.loads(decompress((FIXTURES / "build-1.4.4-slsa.json.gz").read_bytes()))
    return (json.dumps(document, separators=(",", ":")) + "\n").encode()


@cache
def altered_bundle() -> bytes:
    """Return the real bundle with one bit of its signature changed."""
    document = json.loads(bundle_line())
    signature = document["dsseEnvelope"]["signatures"][0]
    raw = bytearray(b64decode(signature["sig"]))
    raw[-1] ^= 1
    signature["sig"] = b64encode(raw).decode()
    return (json.dumps(document, separators=(",", ":")) + "\n").encode()


@cache
def foreign_bundle() -> bytes:
    """Return a real bundle of ``pypa/sampleproject``, valid under the same root."""
    record = json.loads(
        decompress((FIXTURES / "sampleproject-4.0.0-publish.json.gz").read_bytes())
    )
    attestation = record["attestation_bundles"][0]["attestations"][0]
    return Attestation.model_validate(attestation).to_bundle().to_json().encode()


@cache
def root() -> bytes:
    """Return the Sigstore Public Good trusted root the bundle was signed under."""
    return decompress((FIXTURES / "sigstore-public-root.json.gz").read_bytes())


@cache
def gh_record() -> bytes:
    """Return the sealed record of the two real ``gh attestation verify`` runs."""
    return decompress((FIXTURES / "build-1.4.4-gh-verification.json.gz").read_bytes())


def digest(data: bytes) -> str:
    """Return the SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def distributions(*names: str) -> list[dict[str, str]]:
    """Return the named distributions with their real digests."""
    return [{"name": name, "sha256": DIGESTS[name]} for name in names or (WHEEL, SDIST)]


def scope(**changes: Any) -> bytes:
    """Return a scope record designating ``build`` 1.4.4, with ``changes``."""
    designated = {
        "tag_name": "1.4.4",
        "display_name": "1.4.4",
        "tag_object": TAG_OBJECT,
        "peeled_commit": SOURCE,
        "published_at": TAGGED_AT,
        "witness_url": "https://github.com/pypa/build/releases/tag/1.4.4",
    }
    entry = {
        "repository": "build",
        "github": "pypa/build",
        "state": "released",
        "latest_applicable_release": designated,
    }
    document = {
        "schema_version": "rigor.standards.release-scope.v1",
        "captured_at": "2026-12-17T05:00:00Z",
        "repositories": [entry],
    } | changes
    return json.dumps(document).encode()


def packet(**changes: Any) -> bytes:
    """Return a verification packet for ``build`` 1.4.4, with ``changes``."""
    document = {
        "schema_version": "rigor.standards.release-verification.v1",
        "repository": "build",
        "tag_name": "1.4.4",
        "assessment": "current",
        "tag_object": TAG_OBJECT,
        "source_commit": SOURCE,
        "distributions": distributions(),
        "bundles": [digest(bundle_line())],
        "gh_verification_record_sha256": digest(gh_record()),
    } | changes
    return json.dumps(document).encode()


def assets(**changes: Any) -> bytes:
    """Return an assets record for ``build`` 1.4.4, with ``changes``."""
    document = {
        "schema_version": "rigor.standards.release-assets.v1",
        "repository": "build",
        "tag_name": "1.4.4",
        "tag_object": TAG_OBJECT,
        "peeled_commit": SOURCE,
        "captured_at": "2026-12-17T05:00:00Z",
        "assets": distributions(),
    } | changes
    return json.dumps(document).encode()
