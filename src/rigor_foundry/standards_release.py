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
   names the same release;
4. the supplied bundles are exactly the ones the packet names;
5. each bundle verifies in process under the pinned Sigstore root for the
   release's repository, source commit and tag;
6. the statements' subjects, as name and digest pairs, are exactly the
   distributions, so a missing, extra or conflicting subject fails;
7. the assets are exactly the distributions and any of the bundles that were just
   verified, which cannot sign themselves; the result lists these apart;
8. the release's tag object, held by the audited repository, is an annotated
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
import json
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from importlib.util import find_spec
from typing import TYPE_CHECKING, Final

from .model_primitives import parse_utc_timestamp
from .standards_release_records import (
    PINNED_CALLEE_POLICY_SHA256,
    PINNED_GH_VERIFICATION_RECORD_SHA256,
    PINNED_RELEASE_ASSETS_SHA256,
    PINNED_RELEASE_SCOPE_SHA256,
    PINNED_RELEASE_VERIFICATION_SHA256,
    GhVerification,
    GhVerificationRecord,
    ReleaseVerification,
    parse_callee_policy,
    parse_gh_verification_record,
    parse_release_assets,
    parse_release_scope,
    parse_release_verification,
)
from .tier0_repository import CommittedTree, RepositoryError

if TYPE_CHECKING:
    from .standards_release_signature import SignedProvenance

PINNED_SIGSTORE_ROOT_SHA256: Final[str | None] = None
"""SHA-256 of the Sigstore trusted root with authority; none is pinned yet."""
_CLASS_REASONS: Final = {
    "inline": ("release-inline-attestation", "the caller signed its own attestation"),
    "signer-mismatch": (
        "release-signer-mismatch",
        "a bundle's signer is not the reusable call the release workflow makes",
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


_GH_BOUND: Final = {
    "--signer-digest": "signer_digest",
    "--source-digest": "source_digest",
    "--source-ref": "source_ref",
}
"""Each option that binds a claim, and the claim it must name when it is given."""
_GH_FLAGS: Final = frozenset(
    {"--bundle", "--repo", "--signer-workflow", "--custom-trusted-root", "--format", *_GH_BOUND}
)
_GH_HOSTED: Final = "--deny-self-hosted-runners"
"""The option without a value, accepted as the last word of a command."""


def _dig(value: object, *keys: str) -> object:
    """Return a nested member of decoded JSON, or ``None`` where a level is missing."""
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


_CERTIFICATE_FIELDS: Final = {
    "buildSignerURI": "signer_uri",
    "buildSignerDigest": "signer_digest",
    "buildConfigURI": "config_uri",
    "buildConfigDigest": "config_digest",
    "sourceRepositoryURI": "source_uri",
    "sourceRepositoryDigest": "source_digest",
    "sourceRepositoryRef": "source_ref",
}
"""Each certificate field ``gh`` reports, and the authenticated claim it must equal."""


def _pairs(value: object) -> set[tuple[str, str]] | None:
    """Return a statement's subjects as name and digest pairs, or ``None`` when malformed."""
    if not isinstance(value, list):
        return None
    found: set[tuple[str, str]] = set()
    for item in value:
        name, digest = _dig(item, "name"), _dig(item, "digest", "sha256")
        if not (isinstance(name, str) and isinstance(digest, str)):
            return None
        found.add((name, digest))
    return found


def _result_binds(result: object, signed: SignedProvenance, bundle: object) -> bool:
    """Return whether one ``gh`` result reports exactly this authenticated bundle."""
    certificate = _dig(result, "verificationResult", "signature", "certificate")
    subjects = _pairs(_dig(result, "verificationResult", "statement", "subject"))
    return (
        all(
            _dig(certificate, key) == signed.claims[claim]
            for key, claim in _CERTIFICATE_FIELDS.items()
        )
        and subjects == {(found.name, found.sha256) for found in signed.subjects}
        and _dig(result, "attestation", "bundle") == bundle
    )


def _output_binds(output: str, signed: SignedProvenance, bundle: object) -> bool:
    """Return whether ``gh``'s JSON output reports this bundle and nothing else."""
    try:
        results = json.loads(output)
    except ValueError:
        return False
    return (
        isinstance(results, list)
        and bool(results)
        and all(_result_binds(result, signed, bundle) for result in results)
    )


def _verification_problem(
    item: GhVerification,
    github: str,
    by_bundle: Mapping[str, tuple[SignedProvenance, object]],
    paths: dict[str, str],
) -> str:
    """Return why one sealed ``gh`` verification does not bind, or ``""`` when it does."""
    command = list(item.command)
    rest = command[4:-1] if command[-1:] == [_GH_HOSTED] else command[4:]
    flags = dict(zip(rest[0::2], rest[1::2], strict=False))
    if (
        command[:3] != ["gh", "attestation", "verify"]
        or len(command) < 4
        or len(rest) % 2
        or len(flags) != len(rest) // 2
        or not set(flags) <= _GH_FLAGS
    ):
        return f"the command for {item.artifact} is not one unambiguous gh attestation verify"
    if item.bundle_sha256 not in by_bundle:
        return f"the verification of {item.artifact} names a bundle that was not supplied"
    signed, bundle = by_bundle[item.bundle_sha256]
    signer = signed.claims["signer_uri"].removeprefix("https://github.com/").split("@", 1)[0]
    path = flags.get("--bundle", "")
    if (
        command[3] != item.artifact
        or flags.get("--repo") != github
        or flags.get("--signer-workflow") != signer
        or flags.get("--format") != "json"
        or any(
            flags.get(flag, signed.claims[of]) != signed.claims[of]
            for flag, of in _GH_BOUND.items()
        )
        or not path
        or paths.setdefault(path, item.bundle_sha256) != item.bundle_sha256
        or paths.setdefault(f"digest:{item.bundle_sha256}", path) != path
        or item.exit_status != 0
        or (item.artifact, item.artifact_sha256)
        not in {(found.name, found.sha256) for found in signed.subjects}
        or not _output_binds(item.output, signed, bundle)
    ):
        return f"the verification of {item.artifact} is not bound to its bundle or did not succeed"
    return ""


def _gh_binds(
    record: GhVerificationRecord,
    packet: ReleaseVerification,
    github: str,
    by_bundle: Mapping[str, tuple[SignedProvenance, object]],
) -> str:
    """Return why the sealed ``gh`` record does not bind the release, or ``""`` when it does."""
    if (record.sha256, record.repository, record.tag_name) != (
        packet.gh_record_sha256,
        packet.repository,
        packet.tag_name,
    ):
        return "the record is not the one the packet names"
    covered = sorted((item.artifact, item.artifact_sha256) for item in record.verifications)
    if covered != sorted((item.name, item.sha256) for item in packet.distributions):
        return "the record does not cover each distribution exactly once"
    paths: dict[str, str] = {}
    problems = [
        _verification_problem(item, github, by_bundle, paths) for item in record.verifications
    ]
    return next((problem for problem in problems if problem), "")


def release_pins(release: ReleaseInputs | None) -> list[tuple[str, str | None, str | None]]:
    """Return each supplied release input's given pin with the one RIGOR holds.

    Parameters
    ----------
    release : ReleaseInputs | None
        The supplied release inputs.

    Returns
    -------
    list[tuple[str, str | None, str | None]]
        The input's name, the pin given for it and the pin RIGOR holds, for every
        supplied input.
    """
    if release is None:
        return []
    named = (
        ("the release scope record", release.scope, PINNED_RELEASE_SCOPE_SHA256),
        (
            "the release verification packet",
            release.verification,
            PINNED_RELEASE_VERIFICATION_SHA256,
        ),
        ("the release assets record", release.assets, PINNED_RELEASE_ASSETS_SHA256),
        ("the gh verification record", release.gh_record, PINNED_GH_VERIFICATION_RECORD_SHA256),
        ("the callee policy", release.callee_policy, PINNED_CALLEE_POLICY_SHA256),
        ("the Sigstore root", release.root, PINNED_SIGSTORE_ROOT_SHA256),
    )
    return [(name, supplied.sha256, own) for name, supplied, own in named if supplied is not None]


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
    if packet.assessment == "historical":
        reasons.append(
            _reason(
                "release-historical-publication-unknown",
                "a historical release's own publication time is not recorded",
            )
        )
    elif captured < parse_utc_timestamp(designated.published_at, "published_at"):
        return finish("release-assets-stale", "the assets were captured before the release")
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
    by_bundle = dict(
        zip((hashlib.sha256(bundle).hexdigest() for bundle in inputs.bundles), signed, strict=True)
    )
    pairs = [(found.name, found.sha256) for item in signed for found in item.subjects]
    if len(set(pairs)) != len(pairs) or set(pairs) != {
        (item.name, item.sha256) for item in packet.distributions
    }:
        return finish(
            "release-subjects-mismatch",
            "the bundles do not sign each distribution exactly once, with its digest",
        )
    let_through = [asset for asset in assets.assets if asset.sha256 in by_bundle]
    if set(assets.assets) - set(let_through) != set(packet.distributions):
        return finish(
            "release-distributions-mismatch",
            "the assets beside the verified bundles are not the signed distributions",
        )
    block["assets"] = {
        "signed": [asdict(item) for item in packet.distributions],
        "bundles": [asdict(item) for item in let_through],
    }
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
    shapes = {
        caller: release_shape(
            tree,
            github=entry.github,
            source_commit=packet.source_commit,
            tag_name=packet.tag_name,
            caller_path=caller,
            policy=policy,
        )
        for caller in sorted({item.caller for item in signed})
    }
    bundles: list[dict[str, object]] = []
    for digest, item in sorted(by_bundle.items()):
        call = shapes[item.caller].call
        inline = item.claims["signer_uri"] == item.claims["config_uri"]
        matches = call is not None and (
            item.claims["signer_uri"],
            item.claims["signer_digest"],
        ) == (call.signer_uri, call.commit)
        mismatch = "signer-mismatch"
        bundles.append(
            {
                "bundle_sha256": digest,
                "caller": item.caller,
                "signer_uri": item.claims["signer_uri"],
                "signer_matches_shape": matches,
                "classification": "inline"
                if inline
                else (shapes[item.caller].classification if matches else mismatch),
            }
        )
    classes = sorted({str(bundle["classification"]) for bundle in bundles})
    block |= {
        "bundles": bundles,
        "classification": classes,
        "shape": {caller: shape.to_dict() for caller, shape in shapes.items()},
        "signer_matches_shape": all(bundle["signer_matches_shape"] for bundle in bundles),
    }
    reasons.extend(_reason(*_CLASS_REASONS[key]) for key in classes if key in _CLASS_REASONS)
    reasons.extend(reason for shape in shapes.values() for reason in shape.reasons)
    if inputs.gh_record is None:
        reasons.append(_reason("release-gh-record-missing", "no sealed gh verification record"))
    else:
        record = parse_gh_verification_record(inputs.gh_record.data)
        pins["gh_verification_record"] = [
            record.sha256,
            _pinned("the gh verification record", record.sha256, inputs.gh_record.sha256),
        ]
        raw = {hashlib.sha256(bundle).hexdigest(): bundle for bundle in inputs.bundles}
        documents = {digest: (item, json.loads(raw[digest])) for digest, item in by_bundle.items()}
        problem = _gh_binds(record, packet, entry.github, documents)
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
