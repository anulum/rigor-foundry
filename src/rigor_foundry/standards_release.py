# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the R02 release gate of a standards audit, diagnostics only
"""Report whether a released repository's designated release is verified for R02.

This is the first half of the release gate: it never completes. Every step
runs and reports, but ``complete`` is ``False`` in every case, with the reason
``release-positive-path-unproven``, until a real release of the qualifying
pattern has been read through it.

The steps, in order; the first that cannot hold stops the block with its
coded reason:

1. the pinned scope record says the repository is ``released`` and designates
   its latest applicable release as of a capture no later than the audit;
2. the pinned verification packet names that release (a ``historical``
   packet is reported and never counts as current);
3. the pinned assets record, captured between the release and the audit,
   names the same release, and its assets equal the packet's distributions;
4. the supplied bundles are exactly the ones the packet names;
5. each bundle verifies in process under the pinned Sigstore root for the
   release's repository, source commit and tag;
6. the statements' subjects, as name and digest pairs, are exactly the
   distributions, so a missing, extra or conflicting subject fails;
7. the release's tag object, held by the audited repository, is an annotated
   tag of that name peeling to the source commit, and the source commit is
   the audited commit or one of its ancestors, as commit objects show.

The caller workflow is the certificate's Build Config URI, which GitHub
issues for the source repository at the tag. Then, without stopping, the
block reports the workflows' shape, the
authenticated classification (``inline`` when the certificate's signer is its
caller, else the shape's), whether the signer matches the shape, the sealed
``gh`` record's binding, and that the fix of the release checker's earlier
false positive is not yet bound to the reviewed identity of the checker that
runs.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from importlib.util import find_spec
from itertools import pairwise
from typing import Final

from .model_primitives import parse_utc_timestamp
from .standards_release_records import (
    GhVerificationRecord,
    ReleaseVerification,
    parse_callee_policy,
    parse_gh_verification_record,
    parse_release_assets,
    parse_release_scope,
    parse_release_verification,
)
from .tier0_repository import CommittedTree, RepositoryError

PINNED_SIGSTORE_ROOT_SHA256: Final[str | None] = None
"""SHA-256 of the Sigstore trusted root with authority; none is pinned yet."""
_CLASS_REASONS: Final = {
    "inline": ("release-inline-attestation", "the caller signed its own attestation"),
    "l3-variant-pending-equivalence": (
        "release-l3-variant-pending-equivalence",
        "this variant of the reusable-workflow pattern awaits an equivalence decision",
    ),
}
"""The reason each classification that cannot qualify adds."""


class ReleaseInputError(ValueError):
    """Raised when a release input refuses the audit: a pin mismatch or a future capture."""


@dataclass(frozen=True)
class PinnedInput:
    """One supplied release input and the digest it is pinned by, if any."""

    data: bytes
    sha256: str | None = None


@dataclass(frozen=True)
class ReleaseInputs:
    """Every input the release gate reads."""

    scope: PinnedInput | None = None
    verification: PinnedInput | None = None
    assets: PinnedInput | None = None
    gh_record: PinnedInput | None = None
    callee_policy: PinnedInput | None = None
    root: PinnedInput | None = None
    bundles: Sequence[bytes] = ()


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason."""
    return {"code": code, "detail": detail}


def _pinned(name: str, actual: str, pin: str | None) -> bool:
    """Return whether a supplied input has its pin; refuse one with another digest."""
    if pin is None:
        return False
    if actual != pin:
        raise ReleaseInputError(f"{name} does not have its pinned digest")
    return True


def _tag_header(tree: CommittedTree, tag_object: str) -> dict[str, str]:
    """Return the ``object``, ``type`` and ``tag`` headers of an annotated tag object."""
    if tree.object_type(tag_object) != "tag":
        return {}
    completed = tree.runner.run(
        tree.path, "-c", f"safe.directory={tree.path}", "cat-file", "tag", tag_object
    )
    header = completed.stdout.split(b"\n\n", 1)[0].decode("utf-8", errors="replace")
    fields: dict[str, str] = {}
    for line in header.splitlines():
        key, _space, value = line.partition(" ")
        fields.setdefault(key, value)
    return {key: fields.get(key, "") for key in ("object", "type", "tag")}


def _gh_binds(record: GhVerificationRecord, packet: ReleaseVerification, signer: str) -> str:
    """Return why the sealed ``gh`` record does not bind the packet, or ``""`` when it does."""
    if (record.sha256, record.tag_name) != (packet.gh_record_sha256, packet.tag_name):
        return "the record is not the one the packet names"
    expected = {(item.name, item.sha256) for item in packet.distributions}
    covered = {(item.artifact, item.artifact_sha256) for item in record.verifications}
    if covered != expected or len(record.verifications) != len(expected):
        return "the record does not cover each distribution exactly once"
    for item in record.verifications:
        command = list(item.command)
        flags = dict(pairwise(command))
        if (
            command[:3] != ["gh", "attestation", "verify"]
            or item.exit_status != 0
            or item.bundle_sha256 not in packet.bundles
            or "--bundle" not in flags
            or flags.get("--signer-workflow") != signer
        ):
            return f"the verification of {item.artifact} is not bound or did not succeed"
    return ""


def evaluate_release(
    tree: CommittedTree,
    *,
    repository: str,
    audited_at: datetime,
    inputs: ReleaseInputs,
) -> dict[str, object]:
    """Return the ``release`` block of a standards audit.

    Parameters
    ----------
    tree : CommittedTree
        The audited commit's committed tree.
    repository : str
        The audited repository's name.
    audited_at : datetime
        The audit's own timezone-aware instant.
    inputs : ReleaseInputs
        The supplied records, bundles and root, with their pins.

    Returns
    -------
    dict[str, object]
        The block: never complete; whether it was assessed; the scope, release,
        classification, shape and signer match; the digests and pins of the
        inputs; and every coded reason.

    Raises
    ------
    ReleaseInputError
        When an input does not have its pinned digest, or the scope or assets
        were captured after the audit.
    ValueError
        When a supplied record is malformed.
    """
    reasons: list[dict[str, str]] = []
    block: dict[str, object] = {
        "complete": False,
        "assessed": False,
        "state": None,
        "tag_name": None,
        "assessment": None,
        "classification": None,
        "shape": None,
        "signer_matches_shape": None,
        "inputs": {},
        "reasons": reasons,
    }
    pins: dict[str, object] = {}
    block["inputs"] = pins

    def finish(code: str, detail: str) -> dict[str, object]:
        reasons.append(_reason(code, detail))
        reasons.append(
            _reason(
                "release-positive-path-unproven",
                "no real release of the qualifying pattern has been read through this gate",
            )
        )
        return block

    if inputs.scope is None:
        return finish("release-scope-missing", "no release scope record was supplied")
    scope = parse_release_scope(inputs.scope.data)
    pins["release_scope"] = [
        scope.sha256,
        _pinned("the release scope", scope.sha256, inputs.scope.sha256),
    ]
    if parse_utc_timestamp(scope.captured_at, "captured_at") > audited_at:
        raise ReleaseInputError("the release scope was captured after the audit")
    entry = scope.entries.get(repository)
    block["state"] = "unknown" if entry is None else entry.state
    if entry is None or entry.designated is None:
        return finish("release-scope-unknown", f"the scope does not show {repository} released")
    designated = entry.designated
    if inputs.verification is None:
        return finish("release-packet-missing", "no release verification packet was supplied")
    packet = parse_release_verification(inputs.verification.data)
    pins["release_verification"] = [
        packet.sha256,
        _pinned("the release verification packet", packet.sha256, inputs.verification.sha256),
    ]
    block |= {"tag_name": packet.tag_name, "assessment": packet.assessment}
    if packet.repository != repository:
        return finish("release-packet-other-repository", f"the packet is for {packet.repository}")
    designation = (designated.tag_name, designated.tag_object, designated.peeled_commit)
    if packet.assessment == "historical":
        reasons.append(_reason("release-historical", "a historical assessment is never current"))
    elif (packet.tag_name, packet.tag_object, packet.source_commit) != designation:
        return finish("release-not-designated", f"the scope designates {designated.tag_name}")
    if inputs.assets is None:
        return finish("release-assets-missing", "no release assets record was supplied")
    assets = parse_release_assets(inputs.assets.data)
    pins["release_assets"] = [
        assets.sha256,
        _pinned("the release assets", assets.sha256, inputs.assets.sha256),
    ]
    captured = parse_utc_timestamp(assets.captured_at, "captured_at")
    if captured > audited_at:
        raise ReleaseInputError("the release assets were captured after the audit")
    subject = (packet.repository, packet.tag_name, packet.tag_object, packet.source_commit)
    if (assets.repository, assets.tag_name, assets.tag_object, assets.peeled_commit) != subject:
        return finish("release-assets-mismatch", "the assets record is for another release")
    if captured < parse_utc_timestamp(designated.published_at, "published_at"):
        return finish("release-assets-stale", "the assets were captured before the release")
    if set(assets.assets) != set(packet.distributions):
        return finish(
            "release-distributions-mismatch", "the packet's distributions are not the assets"
        )
    supplied = {hashlib.sha256(bundle).hexdigest() for bundle in inputs.bundles}
    if supplied != packet.bundles or len(inputs.bundles) != len(packet.bundles):
        return finish("release-bundles-mismatch", "the bundles are not exactly the packet's")
    if inputs.root is None or find_spec("sigstore") is None:
        return finish(
            "release-verifier-unavailable",
            "a Sigstore trusted root and RIGOR's provenance extra are both needed",
        )
    root_digest = hashlib.sha256(inputs.root.data).hexdigest()
    pins["sigstore_root"] = [
        root_digest,
        _pinned("the Sigstore root", root_digest, inputs.root.sha256),
    ]

    from .standards_release_signature import ProvenanceRefused, ReleaseSource, verify_provenance
    from .standards_release_workflow import release_shape

    source = ReleaseSource(entry.github, packet.source_commit, packet.tag_name)
    try:
        signed = [verify_provenance(bundle, inputs.root.data, source) for bundle in inputs.bundles]
    except ProvenanceRefused as refused:
        return finish(refused.code, str(refused))
    block["assessed"] = True
    prefix = f"https://github.com/{entry.github}/"
    suffix = f"@{source.ref}"
    caller = signed[0].claims["config_uri"].removeprefix(prefix).removesuffix(suffix)
    subjects = {(found.name, found.sha256) for item in signed for found in item.subjects}
    if subjects != {(item.name, item.sha256) for item in packet.distributions}:
        return finish(
            "release-subjects-mismatch",
            "the signed subjects are not exactly the distributions, each with one digest",
        )
    header = _tag_header(tree, packet.tag_object)
    if header != {"object": packet.source_commit, "type": "commit", "tag": packet.tag_name}:
        return finish("release-tag-mismatch", "the tag object is not this release's annotated tag")
    try:
        descends = tree.is_ancestor(packet.source_commit, tree.revision)
        detail = "the release's source commit is not in the audited history"
    except RepositoryError as error:
        descends, detail = False, str(error)
    if not descends:
        return finish("release-source-not-in-history", detail)
    policy = None
    if inputs.callee_policy is not None:
        policy = parse_callee_policy(inputs.callee_policy.data)
        pins["callee_policy"] = [
            policy.sha256,
            _pinned("the callee policy", policy.sha256, inputs.callee_policy.sha256),
        ]
    shape = release_shape(
        tree,
        github=entry.github,
        source_commit=packet.source_commit,
        tag_name=packet.tag_name,
        caller_path=caller,
        policy=policy,
    )
    inline = all(item.claims["signer_uri"] == item.claims["config_uri"] for item in signed)
    call = shape.call
    classification = "inline" if inline else shape.classification
    block |= {
        "shape": shape.to_dict(),
        "classification": classification,
        "signer_matches_shape": call is not None
        and all(
            (item.claims["signer_uri"], item.claims["signer_digest"])
            == (call.signer_uri, call.commit)
            for item in signed
        ),
    }
    reasons.extend(
        _reason(*_CLASS_REASONS[key]) for key in [classification] if key in _CLASS_REASONS
    )
    reasons.extend(shape.reasons)
    signer = signed[0].claims["signer_uri"].removeprefix("https://github.com/").split("@", 1)[0]
    if inputs.gh_record is None:
        reasons.append(_reason("release-gh-record-missing", "no sealed gh verification record"))
    else:
        record = parse_gh_verification_record(inputs.gh_record.data)
        pins["gh_verification_record"] = [
            record.sha256,
            _pinned("the gh verification record", record.sha256, inputs.gh_record.sha256),
        ]
        problem = _gh_binds(record, packet, signer)
        if problem:
            reasons.append(_reason("release-gh-record-mismatch", problem))
    reasons.append(
        _reason(
            "release-checker-closure-unbound",
            "the checker fix this gate relies on is not yet bound to the running checker's identity",
        )
    )
    return finish(
        "release-diagnostics-only",
        "this gate reports and never completes before its positive path is proven",
    )
