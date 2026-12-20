# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt evidence

"""Hold real receipt inputs against a real repository, profile and public inventory."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.jcs import canonical_json_bytes, jcs_sha256
from rigor_foundry.standards_receipt_evidence import (
    OrdinantiaProfile,
    check_public_inventory,
    input_verdicts,
    parse_ordinantia_profile,
)
from rigor_foundry.standards_receipt_model import PAYLOAD_SCHEMA
from rigor_foundry.standards_receipt_payload import parse_receipt_payload
from rigor_foundry.standards_record_fields import GenerationRecordError
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

PROFILE: dict[str, Any] = {
    "repository": "example",
    "production_k2_release_attested": False,
    "licence": "Apache-2.0",
}
DECISION = "d" * 64
NAMES = ["alpha", "example"]
INVENTORY = canonical_json_bytes(NAMES)
P12 = {
    "locale": "sk",
    "profile_inputs": [{"repository": "example", "effective_profile_lock_sha256": "2" * 64}],
    "public_inventory_sha256": hashlib.sha256(INVENTORY).hexdigest(),
    "total_public_repositories": 2,
    "standards_url": "https://www.anulum.li/standards/",
    "decision_digests": [DECISION],
}


@dataclass
class Repository:
    """A real repository with a source commit, an audited commit and their blob ids."""

    git: GitRepository
    tree: CommittedTree
    source: str
    blobs: dict[str, str]


def _build(tmp_path: Path) -> Repository:
    """Commit the source files, then an audited commit on top of them.

    Parameters
    ----------
    tmp_path : Path
        Where the repository goes.

    Returns
    -------
    Repository
        The repository, its tree at the audited commit, the source revision and the
        source blob ids of README.md, REUSE.toml and profile/README.md.
    """
    git = GitRepository.create(tmp_path / "example")
    git.write_text("README.md", "# Example\n")
    git.write_text("REUSE.toml", "version = 1\n")
    git.write_text("profile/README.md", "# Profile\n")
    source = git.commit()
    blobs = {
        path: git.git_command("rev-parse", f"{source}:{path}").stdout.strip()
        for path in ("README.md", "REUSE.toml", "profile/README.md")
    }
    git.write_text("COMPLIANCE.md", "# Compliance\n")
    git.commit()
    tree = read_committed_tree(GitRunner(), "example", git.root, RepoKind.FLAGSHIP)
    return Repository(git, tree, source, blobs)


def _lock_inputs() -> dict[str, Any]:
    """Return a repository document's lock inputs bound to the test profile.

    Returns
    -------
    dict[str, Any]
        The lock and a null aggregate.
    """
    return {
        "effective_profile_lock_sha256": jcs_sha256(PROFILE),
        "ecosystem_aggregate_sha256": None,
    }


def _payload(repo: Repository) -> dict[str, Any]:
    """Return a payload whose every checkable input matches the repository.

    Parameters
    ----------
    repo : Repository
        The repository.

    Returns
    -------
    dict[str, Any]
        The payload.
    """
    readme = repo.git.root / "profile" / "README.md"
    calls = {
        "COMPLIANCE.md": (
            "generate_compliance_md",
            {
                **_lock_inputs(),
                "existing_text": None,
                "reuse_toml_blob_id": repo.blobs["REUSE.toml"],
                "decision_digests": [DECISION],
            },
        ),
        "README.md": (
            "render_readme_standards_section",
            {
                **_lock_inputs(),
                "readme": {"path": "README.md", "blob_id": repo.blobs["README.md"]},
            },
        ),
        "docs/p12.sk.md": (
            "generate_p12_profile_aggregate",
            {"selected_output": "p12-aggregate", **copy.deepcopy(P12)},
        ),
        "profile/README.md": (
            "render_p12_profile_readme_section",
            {
                "selected_output": "p12-readme-section",
                **copy.deepcopy(P12),
                "readme_path": "profile/README.md",
                "readme_blob_id": repo.blobs["profile/README.md"],
                "readme_text_sha256": hashlib.sha256(readme.read_bytes()).hexdigest(),
            },
        ),
    }
    closure = [{"module": "ordinantia.generators", "sha256": "4" * 64}]
    return {
        "schema_version": PAYLOAD_SCHEMA,
        "subject": {
            "repository": "anulum/example",
            "audited_commit": repo.tree.revision,
            "source_revision": repo.source,
            "inventory_sha256": "c" * 64,
        },
        "generator": {
            "name": "ordinantia",
            "version": "0.9.0",
            "revision": "6" * 40,
            "closure": closure,
            "assets": [],
            "closure_sha256": jcs_sha256({"assets": [], "closure": closure}),
        },
        "invocations": [
            {
                "entry_point": entry,
                "mode": "public",
                "output": {"path": path, "kind": "ordinantia-export", "sha256": "0" * 64},
                "inputs": inputs,
            }
            for path, (entry, inputs) in sorted(calls.items())
        ],
        "captured_at": "2026-12-20T12:00:00Z",
    }


def _profile(document: Any = None) -> OrdinantiaProfile:
    """Parse a profile document for the audited repository and the receipt's subject.

    Parameters
    ----------
    document : Any
        The document; the test profile by default.

    Returns
    -------
    OrdinantiaProfile
        The parsed profile.
    """
    data = json.dumps(PROFILE if document is None else document).encode()
    return parse_ordinantia_profile(
        data, None, repository="example", subject_repository="anulum/example"
    )


def _verdicts(
    repo: Repository,
    payload: dict[str, Any],
    *,
    profile: OrdinantiaProfile | None = None,
    inventory: bytes | None = INVENTORY,
    decisions: frozenset[str] = frozenset({DECISION}),
) -> dict[tuple[str, str], tuple[str, str]]:
    """Return every verdict keyed by output path and member.

    Parameters
    ----------
    repo : Repository
        The repository.
    payload : dict[str, Any]
        The payload.
    profile : OrdinantiaProfile | None
        The parsed profile.
    inventory : bytes | None
        The public inventory.
    decisions : frozenset[str]
        The audit's owner decisions.

    Returns
    -------
    dict[tuple[str, str], tuple[str, str]]
        Each ``(path, member)`` with its verdict and detail.
    """
    verdicts = input_verdicts(
        parse_receipt_payload(payload),
        repo.tree,
        profile=profile,
        public_inventory=inventory,
        decisions=decisions,
    )
    keyed = {
        (item["path"], item["member"]): (item["verdict"], item["detail"]) for item in verdicts
    }
    assert len(keyed) == len(verdicts)
    return keyed


def test_every_checkable_input_is_verified_and_the_rest_unverified(tmp_path: Path) -> None:
    """Source blobs, decisions, the profile and the inventory verify; P12 locks and URL do not."""
    repo = _build(tmp_path)
    verdicts = _verdicts(repo, _payload(repo), profile=_profile())
    unverified = {key for key, (verdict, _detail) in verdicts.items() if verdict == "unverified"}
    assert unverified == {
        ("docs/p12.sk.md", "profile_inputs"),
        ("docs/p12.sk.md", "standards_url"),
        ("profile/README.md", "profile_inputs"),
        ("profile/README.md", "standards_url"),
    }
    assert not [key for key, (verdict, _d) in verdicts.items() if verdict == "mismatch"]
    assert verdicts[("COMPLIANCE.md", "effective_profile_lock_sha256")][0] == "verified"
    assert verdicts[("COMPLIANCE.md", "existing_text")][0] == "verified"
    assert verdicts[("COMPLIANCE.md", "reuse_toml_blob_id")][0] == "verified"
    assert verdicts[("COMPLIANCE.md", "decision_digests")][0] == "verified"
    assert verdicts[("README.md", "readme")][0] == "verified"
    assert verdicts[("profile/README.md", "readme_path")][0] == "verified"
    assert verdicts[("docs/p12.sk.md", "public_inventory_sha256")] == (
        "verified",
        "2 public repositories",
    )


def test_without_a_profile_or_inventory_those_inputs_stay_unverified(tmp_path: Path) -> None:
    """Missing evidence is unverified, never a mismatch."""
    repo = _build(tmp_path)
    verdicts = _verdicts(repo, _payload(repo), inventory=None)
    assert verdicts[("COMPLIANCE.md", "effective_profile_lock_sha256")][0] == "unverified"
    assert verdicts[("docs/p12.sk.md", "public_inventory_sha256")][0] == "unverified"


def _set(payload: dict[str, Any], path: str, member: str, value: Any) -> dict[str, Any]:
    """Return the payload with one input of one output replaced.

    Parameters
    ----------
    payload : dict[str, Any]
        The payload.
    path : str
        The output's path.
    member : str
        The input's member.
    value : Any
        The replacement.

    Returns
    -------
    dict[str, Any]
        The changed payload.
    """
    changed = copy.deepcopy(payload)
    for invocation in changed["invocations"]:
        if invocation["output"]["path"] == path:
            invocation["inputs"][member] = value
    return changed


MISMATCHES = [
    (
        "COMPLIANCE.md",
        "existing_text",
        {"path": "COMPLIANCE.md", "blob_id": "a" * 40},
        "existing_text",
    ),
    ("COMPLIANCE.md", "reuse_toml_blob_id", "b" * 40, "reuse_toml_blob_id"),
    ("COMPLIANCE.md", "reuse_toml_blob_id", None, "reuse_toml_blob_id"),
    ("COMPLIANCE.md", "decision_digests", ["e" * 64], "decision_digests"),
    ("README.md", "readme", {"path": "README.md", "blob_id": "a" * 40}, "readme"),
    ("README.md", "readme", {"path": "OTHER.md", "blob_id": "a" * 40}, "readme"),
    ("profile/README.md", "readme_blob_id", "a" * 40, "readme_path"),
    ("profile/README.md", "readme_path", "README.md", "readme_path"),
    ("profile/README.md", "readme_text_sha256", "f" * 64, "readme_path"),
    ("README.md", "ecosystem_aggregate_sha256", "3" * 64, None),
]


@pytest.mark.parametrize(("path", "member", "value", "judged"), MISMATCHES)
def test_each_input_that_disagrees_with_the_source_is_a_mismatch(
    tmp_path: Path, path: str, member: str, value: Any, judged: str | None
) -> None:
    """A wrong blob, path, digest or decision is a mismatch; a stated aggregate is unverified."""
    repo = _build(tmp_path)
    verdicts = _verdicts(repo, _set(_payload(repo), path, member, value), profile=_profile())
    if judged is None:
        assert verdicts[(path, member)][0] == "unverified"
        return
    assert verdicts[(path, judged)][0] == "mismatch"


def test_an_existing_text_of_null_needs_the_output_absent_at_the_source(tmp_path: Path) -> None:
    """A null prior text is a mismatch when the output already existed at the source."""
    repo = _build(tmp_path)
    payload = _payload(repo)
    for invocation in payload["invocations"]:
        if invocation["output"]["path"] == "COMPLIANCE.md":
            invocation["output"]["path"] = "README.md"
            invocation["entry_point"] = "generate_compliance_md"
    payload["invocations"] = [
        item
        for item in payload["invocations"]
        if not (item["output"]["path"] == "README.md" and "readme" in item["inputs"])
    ]
    verdicts = _verdicts(repo, payload, profile=_profile())
    assert verdicts[("README.md", "existing_text")] == (
        "mismatch",
        "README.md exists at the source",
    )


def test_a_null_reuse_blob_needs_no_reuse_file_at_the_source(tmp_path: Path) -> None:
    """Without REUSE.toml at the source, a null blob id verifies."""
    git = GitRepository.create(tmp_path / "bare")
    git.write_text("README.md", "# Example\n")
    git.write_text("profile/README.md", "# Profile\n")
    source = git.commit()
    git.write_text("COMPLIANCE.md", "# Compliance\n")
    git.commit()
    tree = read_committed_tree(GitRunner(), "example", git.root, RepoKind.FLAGSHIP)
    blobs = {
        path: git.git_command("rev-parse", f"{source}:{path}").stdout.strip()
        for path in ("README.md", "profile/README.md")
    }
    repo = Repository(git, tree, source, {**blobs, "REUSE.toml": "0" * 40})
    payload = _set(_payload(repo), "COMPLIANCE.md", "reuse_toml_blob_id", None)
    assert _verdicts(repo, payload)[("COMPLIANCE.md", "reuse_toml_blob_id")][0] == "verified"


def test_a_source_outside_the_audited_history_leaves_the_source_inputs_unverified(
    tmp_path: Path,
) -> None:
    """Without a held source, no blob input can be checked."""
    repo = _build(tmp_path)
    payload = _payload(repo)
    payload["subject"]["source_revision"] = "9" * 40
    verdicts = _verdicts(repo, payload, profile=_profile())
    assert verdicts[("COMPLIANCE.md", "source")] == (
        "unverified",
        "the source revision is not a held ancestor",
    )
    assert ("COMPLIANCE.md", "existing_text") not in verdicts


PROFILE_PROBLEMS = [
    ({**PROFILE, "repository": "other"}, "names another repository"),
    ({**PROFILE, "repository": ""}, "names no repository"),
    ({k: v for k, v in PROFILE.items() if k != "repository"}, "names no repository"),
    ({**PROFILE, "repository": 7}, "names no repository"),
    ({**PROFILE, "repository": "fork/example"}, "is not the receipt's repository"),
    ({**PROFILE, "repository": "anulum/other"}, "is not the receipt's repository"),
    ({**PROFILE, "production_k2_release_attested": True}, "exactly false"),
    ({**PROFILE, "production_k2_release_attested": 0}, "exactly false"),
    ({k: v for k, v in PROFILE.items() if k != "production_k2_release_attested"}, "exactly false"),
]


@pytest.mark.parametrize(("document", "problem"), PROFILE_PROBLEMS)
def test_a_profile_that_cannot_vouch_for_the_repository_is_a_mismatch(
    tmp_path: Path, document: dict[str, Any], problem: str
) -> None:
    """Another name, owner or spelling, and any K2 value but false, are mismatches."""
    parsed = _profile(document)
    assert parsed.problem is not None and problem in parsed.problem
    repo = _build(tmp_path)
    payload = _payload(repo)
    for invocation in payload["invocations"]:
        if "effective_profile_lock_sha256" in invocation["inputs"]:
            invocation["inputs"]["effective_profile_lock_sha256"] = parsed.lock
    verdicts = _verdicts(repo, payload, profile=parsed)
    assert verdicts[("COMPLIANCE.md", "effective_profile_lock_sha256")][0] == "mismatch"


@pytest.mark.parametrize("name", ["example", "EXAMPLE", "anulum/example", "Anulum/Example"])
def test_a_bare_or_owner_name_spelling_vouches_ignoring_case(name: str) -> None:
    """The bare name and the receipt's owner/name both name the audited repository."""
    parsed = _profile({**PROFILE, "repository": name})
    assert parsed.problem is None
    assert parsed.lock == jcs_sha256({**PROFILE, "repository": name})


def test_a_profile_lock_other_than_the_receipt_is_a_mismatch(tmp_path: Path) -> None:
    """A vouching profile whose digest is not the stated lock does not verify it."""
    repo = _build(tmp_path)
    other = _profile({**PROFILE, "licence": "MIT"})
    verdicts = _verdicts(repo, _payload(repo), profile=other)
    assert verdicts[("COMPLIANCE.md", "effective_profile_lock_sha256")] == (
        "mismatch",
        "the profile's digest is another lock",
    )


@pytest.mark.parametrize(
    "data",
    [
        b"{",
        b'{"repository": "example", "repository": "x"}',
        b'{"a": {"b": 1, "b": 2}}',
        b"[]",
        b'{"a": NaN}',
        b'{"a": "\\ud800"}',
        b"\xff",
    ],
)
def test_a_malformed_profile_refuses_the_run(data: bytes) -> None:
    """Bad JSON, repeated names at any depth, a non-object and non-I-JSON values refuse."""
    with pytest.raises(GenerationRecordError):
        parse_ordinantia_profile(data, None, repository="example", subject_repository="a/example")


def test_profile_and_inventory_pins_must_be_their_digests() -> None:
    """A wrong pin refuses; the right pin or none is accepted."""
    data = json.dumps(PROFILE).encode()
    digest = hashlib.sha256(data).hexdigest()
    assert (
        parse_ordinantia_profile(
            data, digest, repository="example", subject_repository="anulum/example"
        ).problem
        is None
    )
    with pytest.raises(
        GenerationRecordError, match="ORDINANTIA profile does not have its given pin"
    ):
        parse_ordinantia_profile(data, "0" * 64, repository="example", subject_repository="a/b")
    assert check_public_inventory(INVENTORY, None) == INVENTORY
    assert check_public_inventory(INVENTORY, hashlib.sha256(INVENTORY).hexdigest()) == INVENTORY
    with pytest.raises(
        GenerationRecordError, match="public inventory does not have its given pin"
    ):
        check_public_inventory(INVENTORY, "0" * 64)


INVENTORIES = [
    (b'["alpha","example"]\n', "is not the receipt's"),
    (canonical_json_bytes(["example", "alpha"]), "canonical sorted array"),
    (canonical_json_bytes(["alpha", "alpha"]), "canonical sorted array"),
    (canonical_json_bytes(["alpha", "owner/example"]), "canonical sorted array"),
    (canonical_json_bytes({"alpha": 1}), "canonical sorted array"),
    (b'["alpha", "example"]', "canonical sorted array"),
    (canonical_json_bytes(["alpha", "beta", "example"]), "is not the inventory's count"),
    (b'["alpha","alpha"', "not strict JSON"),
]


@pytest.mark.parametrize(("data", "detail"), INVENTORIES)
def test_a_public_inventory_must_be_the_receipt_s_canonical_count(
    tmp_path: Path, data: bytes, detail: str
) -> None:
    """The bytes, their canonical sorted unique form and their count must all hold."""
    repo = _build(tmp_path)
    payload = _payload(repo)
    if detail != "is not the receipt's":
        for invocation in payload["invocations"]:
            if "public_inventory_sha256" in invocation["inputs"]:
                invocation["inputs"]["public_inventory_sha256"] = hashlib.sha256(data).hexdigest()
    verdict, found = _verdicts(repo, payload, inventory=data)[
        ("docs/p12.sk.md", "public_inventory_sha256")
    ]
    assert verdict == "mismatch"
    assert detail in found


def test_a_null_reuse_blob_is_a_mismatch_when_reuse_is_not_a_regular_file(tmp_path: Path) -> None:
    """A REUSE.toml link at the source is not absent, so a null blob id does not verify."""
    git = GitRepository.create(tmp_path / "linked")
    git.write_text("README.md", "# Example\n")
    git.write_text("profile/README.md", "# Profile\n")
    git.symlink("REUSE.toml", "README.md")
    source = git.commit()
    git.write_text("COMPLIANCE.md", "# Compliance\n")
    git.commit()
    tree = read_committed_tree(GitRunner(), "example", git.root, RepoKind.FLAGSHIP)
    blobs = {
        path: git.git_command("rev-parse", f"{source}:{path}").stdout.strip()
        for path in ("README.md", "profile/README.md")
    }
    repo = Repository(git, tree, source, {**blobs, "REUSE.toml": "0" * 40})
    payload = _set(_payload(repo), "COMPLIANCE.md", "reuse_toml_blob_id", None)
    assert _verdicts(repo, payload)[("COMPLIANCE.md", "reuse_toml_blob_id")][0] == "mismatch"


def test_a_held_source_off_the_audited_history_leaves_the_source_inputs_unverified(
    tmp_path: Path,
) -> None:
    """A commit the repository holds but the audited commit does not descend from is not held."""
    repo = _build(tmp_path)
    tree = repo.git.git_command("rev-parse", f"{repo.source}^{{tree}}").stdout.strip()
    orphan = repo.git.git_command("commit-tree", tree, "-m", "orphan").stdout.strip()
    payload = _payload(repo)
    payload["subject"]["source_revision"] = orphan
    verdicts = _verdicts(repo, payload, profile=_profile())
    assert verdicts[("COMPLIANCE.md", "source")][0] == "unverified"
