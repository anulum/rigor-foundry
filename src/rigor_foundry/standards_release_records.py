# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the records a release verification is read from
"""Parse the records that say which release a repository has and how it was verified.

Each record is parsed exactly: a fixed field set, full lowercase ids and
digests, UTC timestamps. None has authority by itself: every one is pinned by
its digest, and RIGOR pins none yet, so a production audit admits none until a
pin lands in its own commit; a dry run may pin one.

- ``rigor.standards.release-scope.v1``: for one capture instant, whether each
  repository is ``released``, with its latest applicable release as of that
  capture, or ``unknown``.
Releases are named by their Git tag's own name, ``tag_name``, never by a
release's display title.

- ``rigor.standards.release-verification.v1``: the packet naming the release
  verified, its annotated tag object, source commit, distributions, the digests
  of the Sigstore bundles and of the sealed ``gh`` record.
- ``rigor.standards.release-assets.v1``: the release's assets from a capture
  independent of the packet.
- ``rigor.standards.gh-verification-record.v1``: the sealed ``gh attestation
  verify`` commands, their output and the ``gh`` version.
- ``rigor.standards.callee-policy.v1``: reviewed reusable workflows, each bound
  to its commit and the digest of its bytes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, cast

from .jcs import load_json_document
from .model_primitives import require_utc_timestamp

RELEASE_SCOPE_SCHEMA: Final = "rigor.standards.release-scope.v1"
RELEASE_VERIFICATION_SCHEMA: Final = "rigor.standards.release-verification.v1"
RELEASE_ASSETS_SCHEMA: Final = "rigor.standards.release-assets.v1"
GH_VERIFICATION_RECORD_SCHEMA: Final = "rigor.standards.gh-verification-record.v1"
CALLEE_POLICY_SCHEMA: Final = "rigor.standards.callee-policy.v1"
PINNED_RELEASE_SCOPE_SHA256: Final[str | None] = None
PINNED_RELEASE_VERIFICATION_SHA256: Final[str | None] = None
PINNED_RELEASE_ASSETS_SHA256: Final[str | None] = None
PINNED_GH_VERIFICATION_RECORD_SHA256: Final[str | None] = None
PINNED_CALLEE_POLICY_SHA256: Final[str | None] = None
_COMMIT: Final = re.compile(r"[0-9a-f]{40}")
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")
_GITHUB: Final = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_WORKFLOW_PATH: Final = re.compile(r"\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml")


@dataclass(frozen=True)
class DesignatedRelease:
    """The latest applicable release of a repository as of a scope capture.

    ``tag_name`` is the Git tag's own name; ``display_name`` is the release's
    title, recorded and never compared.
    """

    tag_name: str
    display_name: str | None
    tag_object: str
    peeled_commit: str
    published_at: str
    witness_url: str


@dataclass(frozen=True)
class ScopeEntry:
    """One repository of a scope record: its GitHub name, state and designated release."""

    repository: str
    github: str
    state: str
    designated: DesignatedRelease | None


@dataclass(frozen=True)
class ReleaseScope:
    """The release scope of one capture instant, and the SHA-256 of its bytes."""

    captured_at: str
    entries: Mapping[str, ScopeEntry]
    sha256: str


@dataclass(frozen=True)
class Distribution:
    """One release distribution by name and SHA-256."""

    name: str
    sha256: str


@dataclass(frozen=True)
class ReleaseVerification:
    """The packet naming what was verified for one release."""

    repository: str
    tag_name: str
    assessment: str
    tag_object: str
    source_commit: str
    distributions: tuple[Distribution, ...]
    bundles: frozenset[str]
    gh_record_sha256: str
    sha256: str


@dataclass(frozen=True)
class ReleaseAssets:
    """A release's assets as an independent capture saw them."""

    repository: str
    tag_name: str
    tag_object: str
    peeled_commit: str
    captured_at: str
    assets: tuple[Distribution, ...]
    sha256: str


@dataclass(frozen=True)
class GhVerification:
    """One sealed ``gh attestation verify`` command and what it reported."""

    artifact: str
    artifact_sha256: str
    bundle_sha256: str
    command: tuple[str, ...]
    exit_status: int
    output: str


@dataclass(frozen=True)
class GhVerificationRecord:
    """The sealed ``gh`` verifications of one release."""

    repository: str
    tag_name: str
    gh_version: str
    verifications: tuple[GhVerification, ...]
    sha256: str


@dataclass(frozen=True)
class Callee:
    """One reviewed reusable workflow, bound to its commit and the digest of its bytes.

    ``attest_action`` and ``permissions`` are what the review found the callee
    to use, as the workflow shape names them; they are never assumed.
    """

    repository: str
    path: str
    commit: str
    workflow_sha256: str
    attest_action: str
    permissions: str
    review: str


@dataclass(frozen=True)
class CalleePolicy:
    """The reviewed reusable workflows, keyed by repository, path and commit."""

    callees: Mapping[tuple[str, str, str], Callee]
    sha256: str


def _document(data: bytes, label: str, schema: str, names: frozenset[str]) -> dict[str, object]:
    """Return a record's members after checking its exact field set and schema."""
    document = load_json_document(data, label=label)
    if not isinstance(document, dict) or set(document) != names:
        raise ValueError(f"the {label} must have exactly {sorted(names)}")
    fields = cast(dict[str, object], document)
    if fields["schema_version"] != schema:
        raise ValueError(f"the {label}'s schema_version is not {schema}")
    return fields


def _members(value: object, label: str, names: frozenset[str]) -> dict[str, object]:
    """Return one nested object's members after checking its exact field set."""
    if not isinstance(value, dict) or set(value) != names:
        raise ValueError(f"{label} must have exactly {sorted(names)}")
    return cast(dict[str, object], value)


def _text(value: object, name: str) -> str:
    """Return a non-empty string or refuse the record."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _match(value: object, pattern: re.Pattern[str], name: str, what: str) -> str:
    """Return a string that matches ``pattern`` whole, or refuse the record."""
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValueError(f"{name} must be {what}")
    return value


def _list(value: object, name: str) -> list[object]:
    """Return a non-empty list or refuse the record."""
    if not isinstance(value, list) or not value:
        raise ValueError(f"{name} must be a non-empty list")
    return cast(list[object], value)


def _distributions(value: object, name: str) -> tuple[Distribution, ...]:
    """Return distributions with distinct names, refusing a repeated or conflicting one."""
    found: dict[str, Distribution] = {}
    for item in _list(value, name):
        fields = _members(item, f"each of {name}", frozenset({"name", "sha256"}))
        entry = Distribution(
            _text(fields["name"], f"{name}[].name"),
            _match(fields["sha256"], _DIGEST, f"{name}[].sha256", "a lowercase SHA-256"),
        )
        if entry.name in found:
            raise ValueError(f"{name} names {entry.name} twice")
        found[entry.name] = entry
    return tuple(found[key] for key in sorted(found))


def _designated(value: object) -> DesignatedRelease:
    """Return one designated release."""
    fields = _members(
        value,
        "latest_applicable_release",
        frozenset(
            {
                "tag_name",
                "display_name",
                "tag_object",
                "peeled_commit",
                "published_at",
                "witness_url",
            }
        ),
    )
    witness = _text(fields["witness_url"], "witness_url")
    if not witness.startswith("https://github.com/"):
        raise ValueError("witness_url must be a https://github.com/ address")
    display = fields["display_name"]
    if display is not None and not isinstance(display, str):
        raise ValueError("display_name must be a string or null")
    return DesignatedRelease(
        tag_name=_text(fields["tag_name"], "tag_name"),
        display_name=display,
        tag_object=_match(fields["tag_object"], _COMMIT, "tag_object", "a full object id"),
        peeled_commit=_match(fields["peeled_commit"], _COMMIT, "peeled_commit", "a full id"),
        published_at=require_utc_timestamp(fields["published_at"], "published_at"),
        witness_url=witness,
    )


def parse_release_scope(data: bytes) -> ReleaseScope:
    """Return one release-scope record.

    Parameters
    ----------
    data : bytes
        The record exactly as read.

    Returns
    -------
    ReleaseScope
        The capture instant, each repository's entry and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a scope record, an entry is malformed, a
        ``released`` entry has no designated release or an ``unknown`` one has
        one, a release was published after the capture, or a repository repeats.
    """
    fields = _document(
        data,
        "release scope record",
        RELEASE_SCOPE_SCHEMA,
        frozenset({"schema_version", "captured_at", "repositories"}),
    )
    captured = require_utc_timestamp(fields["captured_at"], "captured_at")
    entries: dict[str, ScopeEntry] = {}
    for item in _list(fields["repositories"], "repositories"):
        entry_fields = _members(
            item,
            "each repository",
            frozenset({"repository", "github", "state", "latest_applicable_release"}),
        )
        repository = _text(entry_fields["repository"], "repository")
        state = entry_fields["state"]
        if not isinstance(state, str) or state not in {"released", "unknown"}:
            raise ValueError("state must be released or unknown")
        raw = entry_fields["latest_applicable_release"]
        designated = None if raw is None else _designated(raw)
        if (state == "released") != (designated is not None):
            raise ValueError(f"{repository}: only a released repository designates a release")
        if designated is not None and designated.published_at > captured:
            raise ValueError(f"{repository}: its release was published after the capture")
        if repository in entries:
            raise ValueError(f"the scope names {repository} twice")
        entries[repository] = ScopeEntry(
            repository=repository,
            github=_match(entry_fields["github"], _GITHUB, "github", "an owner/name pair"),
            state=state,
            designated=designated,
        )
    return ReleaseScope(captured, entries, hashlib.sha256(data).hexdigest())


def parse_release_verification(data: bytes) -> ReleaseVerification:
    """Return one release-verification packet.

    Parameters
    ----------
    data : bytes
        The packet exactly as read.

    Returns
    -------
    ReleaseVerification
        The subject, the assessment kind, the distributions, the bundle digests,
        the ``gh`` record's digest and the SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a packet or a member is malformed or repeated.
    """
    fields = _document(
        data,
        "release verification packet",
        RELEASE_VERIFICATION_SCHEMA,
        frozenset(
            {
                "schema_version",
                "repository",
                "tag_name",
                "assessment",
                "tag_object",
                "source_commit",
                "distributions",
                "bundles",
                "gh_verification_record_sha256",
            }
        ),
    )
    assessment = fields["assessment"]
    if not isinstance(assessment, str) or assessment not in {"current", "historical"}:
        raise ValueError("assessment must be current or historical")
    bundles = [
        _match(item, _DIGEST, "bundles[]", "a lowercase SHA-256")
        for item in _list(fields["bundles"], "bundles")
    ]
    if len(set(bundles)) != len(bundles):
        raise ValueError("bundles names one bundle twice")
    return ReleaseVerification(
        repository=_text(fields["repository"], "repository"),
        tag_name=_text(fields["tag_name"], "tag_name"),
        assessment=assessment,
        tag_object=_match(fields["tag_object"], _COMMIT, "tag_object", "a full object id"),
        source_commit=_match(fields["source_commit"], _COMMIT, "source_commit", "a full id"),
        distributions=_distributions(fields["distributions"], "distributions"),
        bundles=frozenset(bundles),
        gh_record_sha256=_match(
            fields["gh_verification_record_sha256"],
            _DIGEST,
            "gh_verification_record_sha256",
            "a lowercase SHA-256",
        ),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def parse_release_assets(data: bytes) -> ReleaseAssets:
    """Return one release-assets record.

    Parameters
    ----------
    data : bytes
        The record exactly as read.

    Returns
    -------
    ReleaseAssets
        The release's subject, the capture instant, its assets and the SHA-256
        of the bytes.

    Raises
    ------
    ValueError
        When the document is not an assets record or a member is malformed or
        repeated.
    """
    fields = _document(
        data,
        "release assets record",
        RELEASE_ASSETS_SCHEMA,
        frozenset(
            {
                "schema_version",
                "repository",
                "tag_name",
                "tag_object",
                "peeled_commit",
                "captured_at",
                "assets",
            }
        ),
    )
    return ReleaseAssets(
        repository=_text(fields["repository"], "repository"),
        tag_name=_text(fields["tag_name"], "tag_name"),
        tag_object=_match(fields["tag_object"], _COMMIT, "tag_object", "a full object id"),
        peeled_commit=_match(fields["peeled_commit"], _COMMIT, "peeled_commit", "a full id"),
        captured_at=require_utc_timestamp(fields["captured_at"], "captured_at"),
        assets=_distributions(fields["assets"], "assets"),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _verification(value: object) -> GhVerification:
    """Return one sealed ``gh`` verification."""
    fields = _members(
        value,
        "each verification",
        frozenset(
            {"artifact", "artifact_sha256", "bundle_sha256", "command", "exit_status", "output"}
        ),
    )
    command = _list(fields["command"], "command")
    if not all(isinstance(part, str) and part for part in command):
        raise ValueError("command must list non-empty strings")
    status = fields["exit_status"]
    if isinstance(status, bool) or not isinstance(status, int):
        raise ValueError("exit_status must be an integer")
    output = fields["output"]
    if not isinstance(output, str):
        raise ValueError("output must be a string")
    return GhVerification(
        artifact=_text(fields["artifact"], "artifact"),
        artifact_sha256=_match(
            fields["artifact_sha256"], _DIGEST, "artifact_sha256", "a lowercase SHA-256"
        ),
        bundle_sha256=_match(
            fields["bundle_sha256"], _DIGEST, "bundle_sha256", "a lowercase SHA-256"
        ),
        command=tuple(cast(list[str], command)),
        exit_status=status,
        output=output,
    )


def parse_gh_verification_record(data: bytes) -> GhVerificationRecord:
    """Return one sealed ``gh`` verification record.

    Parameters
    ----------
    data : bytes
        The record exactly as read.

    Returns
    -------
    GhVerificationRecord
        The release, the ``gh`` version, each verification and the SHA-256 of
        the bytes.

    Raises
    ------
    ValueError
        When the document is not such a record or a member is malformed.
    """
    fields = _document(
        data,
        "gh verification record",
        GH_VERIFICATION_RECORD_SCHEMA,
        frozenset({"schema_version", "repository", "tag_name", "gh_version", "verifications"}),
    )
    return GhVerificationRecord(
        repository=_text(fields["repository"], "repository"),
        tag_name=_text(fields["tag_name"], "tag_name"),
        gh_version=_text(fields["gh_version"], "gh_version"),
        verifications=tuple(
            _verification(item) for item in _list(fields["verifications"], "verifications")
        ),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def parse_callee_policy(data: bytes) -> CalleePolicy:
    """Return one reviewed callee policy.

    Parameters
    ----------
    data : bytes
        The record exactly as read.

    Returns
    -------
    CalleePolicy
        Each reviewed reusable workflow by repository, path and commit, and the
        SHA-256 of the bytes.

    Raises
    ------
    ValueError
        When the document is not a policy, an entry is malformed, or one
        workflow at one commit is listed twice.
    """
    fields = _document(
        data,
        "callee policy",
        CALLEE_POLICY_SCHEMA,
        frozenset({"schema_version", "callees"}),
    )
    callees: dict[tuple[str, str, str], Callee] = {}
    for item in _list(fields["callees"], "callees"):
        entry = _members(
            item,
            "each callee",
            frozenset(
                {
                    "repository",
                    "path",
                    "commit",
                    "workflow_sha256",
                    "attest_action",
                    "permissions",
                    "review",
                }
            ),
        )
        action, permissions = entry["attest_action"], entry["permissions"]
        if not isinstance(action, str) or action not in {"attest-build-provenance", "attest"}:
            raise ValueError("attest_action must be attest-build-provenance or attest")
        if not isinstance(permissions, str) or permissions not in {"exact", "extended"}:
            raise ValueError("permissions must be exact or extended")
        callee = Callee(
            repository=_match(entry["repository"], _GITHUB, "repository", "an owner/name pair"),
            path=_match(entry["path"], _WORKFLOW_PATH, "path", "a workflow file path"),
            commit=_match(entry["commit"], _COMMIT, "commit", "a full commit id"),
            workflow_sha256=_match(
                entry["workflow_sha256"], _DIGEST, "workflow_sha256", "a lowercase SHA-256"
            ),
            attest_action=action,
            permissions=permissions,
            review=_text(entry["review"], "review"),
        )
        key = (callee.repository, callee.path, callee.commit)
        if key in callees:
            raise ValueError(f"the policy lists {callee.path} at {callee.commit} twice")
        callees[key] = callee
    return CalleePolicy(callees, hashlib.sha256(data).hexdigest())
