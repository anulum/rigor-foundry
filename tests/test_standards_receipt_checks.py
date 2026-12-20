# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — ORDINANTIA regeneration receipt checks

"""Hold real parsed receipts against real committed repositories."""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, timedelta
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.jcs import jcs_sha256
from rigor_foundry.standards_generation import SURFACE_INVENTORY_SCHEMA, parse_surface_inventory
from rigor_foundry.standards_receipt_checks import (
    GENERATOR_LIST_SCHEMA,
    RECEIPT_GENERATORS_RESOURCE,
    RECEIPT_GENERATORS_SHA256,
    ReceiptAssessment,
    ReceiptGeneratorListError,
    assess_receipt_payload,
    packaged_receipt_generators,
    parse_receipt_generators,
)
from rigor_foundry.standards_receipt_model import PAYLOAD_SCHEMA
from rigor_foundry.standards_receipt_payload import parse_receipt_payload
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

LOCK = "1" * 64
AGGREGATE = "2" * 64
P12_AGGREGATE = "3" * 64
CLOSURE = [{"module": "ordinantia.generators", "sha256": "4" * 64}]
ASSETS = [{"path": "src/ordinantia/data/standards.json", "sha256": "5" * 64}]
CLOSURE_SHA256 = jcs_sha256({"assets": ASSETS, "closure": CLOSURE})
REVISION = "6" * 40


def _lock(digest: str = LOCK) -> str:
    """Return a profile-lock header line.

    Parameters
    ----------
    digest : str
        The digest it states.

    Returns
    -------
    str
        The header, as ORDINANTIA writes it.
    """
    return f"<!-- uwg-generated: effective_profile_lock=sha256:{digest} -->\n"


def _aggregate(digest: str) -> str:
    """Return an ecosystem-aggregate header line.

    Parameters
    ----------
    digest : str
        The digest it states.

    Returns
    -------
    str
        The header, as ORDINANTIA writes it.
    """
    return f"<!-- uwg-generated: ecosystem_aggregate=sha256:{digest} -->\n"


OUTPUTS = {
    "PUBLIC-AGENTS.md": _lock() + "# Agents\n",
    "PRACTICES.md": _lock() + _aggregate(AGGREGATE) + "# Practices\n",
    "docs/p12.sk.md": _aggregate(P12_AGGREGATE) + "# Postupy\n",
    "docs/standards.md": _lock() + "## Standards\n",
}
ENTRY_POINTS = {
    "PUBLIC-AGENTS.md": "generate_public_agents_md",
    "PRACTICES.md": "generate_practices_md",
    "docs/p12.sk.md": "generate_p12_profile_aggregate",
    "docs/standards.md": "render_readme_standards_section",
}


def _inputs(path: str) -> dict[str, Any]:
    """Return the exact inputs of an output's entry point.

    Parameters
    ----------
    path : str
        The output's path.

    Returns
    -------
    dict[str, Any]
        The inputs.
    """
    if path == "PUBLIC-AGENTS.md":
        return {"effective_profile_lock_sha256": LOCK, "ecosystem_aggregate_sha256": None}
    if path == "PRACTICES.md":
        return {"effective_profile_lock_sha256": LOCK, "ecosystem_aggregate_sha256": AGGREGATE}
    if path == "docs/standards.md":
        return {
            "effective_profile_lock_sha256": LOCK,
            "ecosystem_aggregate_sha256": None,
            "readme": {"path": "README.md", "blob_id": "a" * 40},
        }
    return {
        "selected_output": "p12-aggregate",
        "locale": "sk",
        "profile_inputs": [{"repository": "example", "effective_profile_lock_sha256": LOCK}],
        "public_inventory_sha256": "7" * 64,
        "total_public_repositories": 1,
        "standards_url": "https://www.anulum.li/standards/",
        "decision_digests": [],
    }


@dataclass
class Receipt:
    """A real repository with committed outputs, its inventory and a receipt payload."""

    repository: GitRepository
    source: str
    tree: CommittedTree
    inventory: dict[str, Any]
    payload: dict[str, Any] = field(default_factory=dict)

    def reread(self) -> None:
        """Move the tree and the inventory to the repository's current commit."""
        self.tree = read_committed_tree(
            GitRunner(), "example", self.repository.root, RepoKind.FLAGSHIP
        )
        self.inventory["commit_sha"] = self.tree.revision
        self.payload["subject"]["audited_commit"] = self.tree.revision
        captured = self.tree.commit_record().committed_at.astimezone(UTC)
        self.payload["captured_at"] = captured.strftime("%Y-%m-%dT%H:%M:%SZ")

    def inventory_bytes(self) -> bytes:
        """Return the inventory's bytes and bind the payload to them.

        Returns
        -------
        bytes
            The inventory document.
        """
        data = json.dumps(self.inventory).encode()
        self.payload["subject"]["inventory_sha256"] = hashlib.sha256(data).hexdigest()
        return data

    def assess(
        self, *, generators: frozenset[tuple[str, str]] = frozenset(), bind: bool = True
    ) -> ReceiptAssessment:
        """Parse the payload and assess it against the tree and the inventory.

        Parameters
        ----------
        generators : frozenset[tuple[str, str]]
            The reviewed generator pairs.
        bind : bool
            Whether to bind the payload's inventory digest to the inventory first.

        Returns
        -------
        ReceiptAssessment
            The assessment.
        """
        data = self.inventory_bytes() if bind else json.dumps(self.inventory).encode()
        inventory = parse_surface_inventory(data)
        return assess_receipt_payload(
            parse_receipt_payload(copy.deepcopy(self.payload)),
            self.tree,
            repository="example",
            inventory=inventory,
            generators=generators,
        )

    def codes(self, **arguments: Any) -> list[str]:
        """Return the refusal codes of an assessment.

        Parameters
        ----------
        **arguments : Any
            Passed to :meth:`assess`.

        Returns
        -------
        list[str]
            The codes, in check order.
        """
        return [reason["code"] for reason in self.assess(**arguments).reasons]


def _invocation(path: str, data: bytes) -> dict[str, Any]:
    """Return a payload invocation for one committed output.

    Parameters
    ----------
    path : str
        The output's path.
    data : bytes
        The output's bytes.

    Returns
    -------
    dict[str, Any]
        The invocation.
    """
    return {
        "entry_point": ENTRY_POINTS[path],
        "mode": "public",
        "output": {
            "path": path,
            "kind": "ordinantia-export",
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "inputs": _inputs(path),
    }


def _build(tmp_path: Path, outputs: dict[str, str] | None = None) -> Receipt:
    """Commit a source, then the outputs, and describe both with an inventory and a payload.

    Parameters
    ----------
    tmp_path : Path
        Where the repository goes.
    outputs : dict[str, str] | None
        The committed outputs, by path; the three valid ones by default.

    Returns
    -------
    Receipt
        The repository, the tree at the outputs' commit, the inventory and the payload.
    """
    chosen = OUTPUTS if outputs is None else outputs
    repository = GitRepository.create(tmp_path / "example")
    repository.write_text("README.md", "# Example\n")
    source = repository.commit()
    for path, text in chosen.items():
        repository.write_text(path, text)
    repository.commit()
    data = {path: text.encode() for path, text in chosen.items()}
    inventory = {
        "schema_version": SURFACE_INVENTORY_SCHEMA,
        "repository": "example",
        "commit_sha": "",
        "entries": [
            *[
                {
                    "path": path,
                    "kind": "ordinantia-export",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                }
                for path, raw in sorted(data.items())
            ],
            {"path": "README.md", "kind": "tracked-generated", "sha256": "8" * 64},
        ],
    }
    payload = {
        "schema_version": PAYLOAD_SCHEMA,
        "subject": {
            "repository": "anulum/example",
            "audited_commit": "",
            "source_revision": source,
            "inventory_sha256": "",
        },
        "generator": {
            "name": "ordinantia",
            "version": "0.9.0",
            "revision": REVISION,
            "closure": CLOSURE,
            "assets": ASSETS,
            "closure_sha256": CLOSURE_SHA256,
        },
        "invocations": [_invocation(path, raw) for path, raw in sorted(data.items())],
        "captured_at": "",
    }
    receipt = Receipt(
        repository,
        source,
        read_committed_tree(GitRunner(), "example", repository.root, RepoKind.FLAGSHIP),
        inventory,
        payload,
    )
    receipt.reread()
    return receipt


def test_a_receipt_bound_to_its_repository_holds(tmp_path: Path) -> None:
    """No refusal; the generator is unassessed until reviewed and the owner unverified."""
    receipt = _build(tmp_path)
    assessment = receipt.assess()
    assert assessment.reasons == ()
    assert assessment.generator == "unassessed"
    assert assessment.owner == "owner-unverified"
    reviewed = receipt.assess(generators=frozenset({(REVISION, CLOSURE_SHA256)}))
    assert reviewed.reasons == ()
    assert reviewed.generator == "assessed"
    other = frozenset({(REVISION, "9" * 64), ("a" * 40, CLOSURE_SHA256)})
    assert receipt.assess(generators=other).generator == "unassessed"


def test_a_capture_at_the_commit_instant_holds_and_earlier_is_stale(tmp_path: Path) -> None:
    """The capture may equal the audited commit's committer time, never precede it."""
    receipt = _build(tmp_path)
    assert receipt.codes() == []
    committed = receipt.tree.commit_record().committed_at.astimezone(UTC)
    earlier = committed - timedelta(seconds=1)
    receipt.payload["captured_at"] = earlier.strftime("%Y-%m-%dT%H:%M:%SZ")
    assert receipt.codes() == ["receipt-capture-stale"]


def test_another_audited_commit_is_refused_without_a_freshness_verdict(tmp_path: Path) -> None:
    """A receipt for another commit says nothing about this commit's time."""
    receipt = _build(tmp_path)
    receipt.payload["subject"]["audited_commit"] = receipt.source
    receipt.payload["captured_at"] = "2000-01-01T00:00:00Z"
    assert receipt.codes() == ["receipt-subject-commit-mismatch"]


def test_a_source_that_is_not_a_held_ancestor_is_refused(tmp_path: Path) -> None:
    """An unknown commit, and a held commit off the audited history, are both refused."""
    receipt = _build(tmp_path)
    receipt.payload["subject"]["source_revision"] = "c" * 40
    assert receipt.codes() == ["receipt-source-not-held"]
    tree = receipt.repository.git_command("rev-parse", "HEAD^{tree}").stdout.strip()
    orphan = receipt.repository.git_command("commit-tree", tree, "-m", "orphan").stdout.strip()
    receipt.payload["subject"]["source_revision"] = orphan
    assert receipt.codes() == ["receipt-source-not-held"]
    receipt.payload["subject"]["source_revision"] = receipt.tree.revision
    assert receipt.codes() == []


def test_the_repository_name_is_matched_without_case_and_the_owner_left_unverified(
    tmp_path: Path,
) -> None:
    """Only the name is known to the audit; another name is refused."""
    receipt = _build(tmp_path)
    receipt.payload["subject"]["repository"] = "Someone-Else/EXAMPLE"
    assessment = receipt.assess()
    assert assessment.reasons == ()
    assert assessment.owner == "owner-unverified"
    receipt.payload["subject"]["repository"] = "anulum/example-other"
    assert receipt.codes() == ["receipt-repository-mismatch"]


def test_a_receipt_over_another_inventory_is_refused(tmp_path: Path) -> None:
    """The stated inventory digest must be the supplied inventory's."""
    receipt = _build(tmp_path)
    receipt.payload["subject"]["inventory_sha256"] = "d" * 64
    assert receipt.codes(bind=False) == ["receipt-inventory-mismatch"]


def test_an_inventory_for_another_subject_is_refused(tmp_path: Path) -> None:
    """The inventory must be for the audited repository and commit."""
    receipt = _build(tmp_path)
    receipt.inventory["repository"] = "other"
    assert receipt.codes() == ["receipt-inventory-other-subject"]
    receipt = _build(tmp_path / "commit")
    receipt.inventory["commit_sha"] = receipt.source
    assert receipt.codes() == ["receipt-inventory-other-subject"]
    receipt = _build(tmp_path / "case")
    receipt.inventory["repository"] = "EXAMPLE"
    assert receipt.codes() == []


def test_listed_outputs_must_be_covered_and_covered_outputs_listed(tmp_path: Path) -> None:
    """Missing and unlisted outputs are each reported; other inventory kinds are ignored."""
    receipt = _build(tmp_path)
    receipt.inventory["entries"].append(
        {"path": "SECURITY.md", "kind": "ordinantia-export", "sha256": "e" * 64}
    )
    assert receipt.codes() == ["receipt-output-missing"]
    receipt = _build(tmp_path / "second")
    receipt.inventory["entries"] = [
        entry for entry in receipt.inventory["entries"] if entry["path"] != "PUBLIC-AGENTS.md"
    ]
    assessment = receipt.assess()
    assert [reason["code"] for reason in assessment.reasons] == ["receipt-output-unlisted"]
    assert "PUBLIC-AGENTS.md" in assessment.reasons[0]["detail"]


def test_a_stated_digest_must_be_the_inventory_digest(tmp_path: Path) -> None:
    """The receipt and the inventory must agree on every output's digest."""
    receipt = _build(tmp_path)
    receipt.inventory["entries"][0]["sha256"] = "f" * 64
    assert receipt.codes() == ["receipt-output-digest-mismatch"]
    receipt = _build(tmp_path / "stated")
    receipt.payload["invocations"][0]["output"]["sha256"] = "f" * 64
    assert receipt.codes() == ["receipt-output-digest-mismatch"]


def test_output_bytes_are_hashed_at_the_audited_commit(tmp_path: Path) -> None:
    """Absent, non-regular and changed outputs are each refused."""
    receipt = _build(tmp_path)
    receipt.repository.git_command("rm", "-q", "PUBLIC-AGENTS.md")
    receipt.repository.commit()
    receipt.reread()
    assert receipt.codes() == ["receipt-output-absent"]
    receipt = _build(tmp_path / "link")
    (receipt.repository.root / "PUBLIC-AGENTS.md").unlink()
    receipt.repository.symlink("PUBLIC-AGENTS.md", "PRACTICES.md")
    receipt.repository.commit()
    receipt.reread()
    assert receipt.codes() == ["receipt-output-not-regular"]
    receipt = _build(tmp_path / "changed")
    receipt.repository.write_text("PUBLIC-AGENTS.md", OUTPUTS["PUBLIC-AGENTS.md"] + "changed\n")
    receipt.repository.commit()
    receipt.reread()
    assert receipt.codes() == ["receipt-output-bytes-mismatch"]


HEADER_CASES = [
    ({"PUBLIC-AGENTS.md": "# Agents\n"}, ["receipt-header-missing"]),
    ({"PUBLIC-AGENTS.md": _lock("9" * 64) + "# Agents\n"}, ["receipt-header-mismatch"]),
    ({"PUBLIC-AGENTS.md": _lock() + _lock() + "# Agents\n"}, ["receipt-header-unexpected"]),
    (
        {"PUBLIC-AGENTS.md": _lock() + _aggregate(AGGREGATE) + "# Agents\n"},
        ["receipt-header-unexpected"],
    ),
    (
        {"PUBLIC-AGENTS.md": _lock().replace("sha256:1", "sha256:A", 1) + "# Agents\n"},
        ["receipt-header-unexpected"],
    ),
    ({"PUBLIC-AGENTS.md": _lock() + "<!-- uwg-generated: -->\n"}, ["receipt-header-unexpected"]),
    ({"PRACTICES.md": _lock() + "# Practices\n"}, ["receipt-header-missing"]),
    ({"PRACTICES.md": _lock() + _aggregate("9" * 64)}, ["receipt-header-mismatch"]),
    ({"PRACTICES.md": _aggregate(AGGREGATE)}, ["receipt-header-missing"]),
    ({"docs/p12.sk.md": "# Postupy\n"}, ["receipt-header-missing"]),
    ({"docs/standards.md": "## Standards\n"}, ["receipt-header-missing"]),
    (
        {"docs/standards.md": _aggregate(P12_AGGREGATE)},
        ["receipt-header-unexpected", "receipt-header-missing"],
    ),
    ({"docs/p12.sk.md": _aggregate("9" * 64) + "# Postupy\n"}, []),
    ({"docs/p12.sk.md": _lock() + _aggregate(P12_AGGREGATE)}, ["receipt-header-unexpected"]),
    (
        {"docs/p12.sk.md": _aggregate(P12_AGGREGATE) + _aggregate(P12_AGGREGATE)},
        ["receipt-header-unexpected"],
    ),
]


@pytest.mark.parametrize(("changed", "expected"), HEADER_CASES)
def test_every_output_carries_exactly_the_headers_of_its_kind(
    tmp_path: Path, changed: dict[str, str], expected: list[str]
) -> None:
    """Repository documents state their lock and any aggregate; P12 exports the aggregate."""
    outputs = dict(OUTPUTS)
    outputs.update(changed)
    receipt = _build(tmp_path, outputs)
    assert receipt.codes() == expected


def test_the_packaged_generator_list_is_pinned_and_empty() -> None:
    """The committed list has its pinned digest and reviews no generator yet."""
    data = resources.files("rigor_foundry").joinpath(RECEIPT_GENERATORS_RESOURCE).read_bytes()
    assert hashlib.sha256(data).hexdigest() == RECEIPT_GENERATORS_SHA256
    assert packaged_receipt_generators() == frozenset()
    assert GENERATOR_LIST_SCHEMA == "rigor.standards.ordinantia-generators.v1"


def _list(entries: Any, schema: str = GENERATOR_LIST_SCHEMA, **extra: Any) -> bytes:
    """Return a generator list document.

    Parameters
    ----------
    entries : Any
        The ``generators`` member.
    schema : str
        The schema version.
    **extra : Any
        Further members.

    Returns
    -------
    bytes
        The document's bytes.
    """
    return json.dumps({"schema_version": schema, "generators": entries, **extra}).encode()


def test_a_reviewed_generator_list_is_parsed_into_pairs() -> None:
    """Sorted, unique entries become the reviewed pairs."""
    data = _list(
        [
            {"revision": "a" * 40, "closure_sha256": "1" * 64},
            {"revision": "a" * 40, "closure_sha256": "2" * 64},
            {"revision": "b" * 64, "closure_sha256": "1" * 64},
        ]
    )
    pairs = parse_receipt_generators(data, expected_sha256=hashlib.sha256(data).hexdigest())
    assert pairs == {("a" * 40, "1" * 64), ("a" * 40, "2" * 64), ("b" * 64, "1" * 64)}


@pytest.mark.parametrize(
    "data",
    [
        b"{",
        b"[]",
        _list([], extra=1),
        _list([], schema="rigor.standards.ordinantia-generators.v2"),
        _list({}),
        _list([[]]),
        _list([{"revision": "a" * 40}]),
        _list([{"revision": "a" * 40, "closure_sha256": "1" * 64, "note": ""}]),
        _list([{"revision": "A" * 40, "closure_sha256": "1" * 64}]),
        _list([{"revision": "a" * 40, "closure_sha256": "1" * 63}]),
        _list(
            [
                {"revision": "b" * 40, "closure_sha256": "1" * 64},
                {"revision": "a" * 40, "closure_sha256": "1" * 64},
            ]
        ),
        _list([{"revision": "a" * 40, "closure_sha256": "1" * 64}] * 2),
    ],
)
def test_a_malformed_generator_list_is_refused(data: bytes) -> None:
    """Bad JSON, extra members, another schema, bad entries and disorder are refused."""
    with pytest.raises(ReceiptGeneratorListError):
        parse_receipt_generators(data, expected_sha256=hashlib.sha256(data).hexdigest())


def test_a_generator_list_without_its_pin_is_refused() -> None:
    """The bytes must have the pinned digest before anything else is read."""
    data = _list([])
    with pytest.raises(ReceiptGeneratorListError, match="not the pin"):
        parse_receipt_generators(data, expected_sha256="0" * 64)
